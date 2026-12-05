/**
 * @file src/nvhttp.cpp
 * @brief Definitions for the nvhttp (GameStream) server.
 */
// macros
#define BOOST_BIND_GLOBAL_PLACEHOLDERS

// standard includes
#include <filesystem>
#include <mutex>
#include <string>
#include <utility>
#include <string>

// lib includes
#include <boost/asio/ssl/context.hpp>
#include <boost/asio/ssl/context_base.hpp>
#include <boost/property_tree/json_parser.hpp>
#include <boost/property_tree/ptree.hpp>
#include <boost/property_tree/xml_parser.hpp>
#include <Simple-Web-Server/server_http.hpp>

// local includes
#include "config.h"
#include "luma_driver_gate.h"
#include "luma_trust_recovery.h"
#include "display_device.h"
#include "file_handler.h"
#include "globals.h"
#include "httpcommon.h"
#include "logging.h"
#include "network.h"
#include "nvhttp.h"
#include "platform/common.h"
#include "process.h"
#include "luma_start_failure.h"
#include "luma_start_journal_file.h"
#include "luma_display_guard.h"
#include "rtsp.h"
#include "stream.h"
#include "system_tray.h"
#include "utility.h"
#include "uuid.h"
#include "video.h"
#include "zwpad.h"
#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
#include "luma_session_lifecycle_v2.h"
#endif

#ifdef _WIN32
  #include "platform/windows/virtual_display.h"
#endif

using namespace std::literals;

namespace nvhttp {

  namespace fs = std::filesystem;
  namespace pt = boost::property_tree;

  using p_named_cert_t = crypto::p_named_cert_t;
  using PERM = crypto::PERM;

  struct client_t {
    std::vector<p_named_cert_t> named_devices;
  };

  struct pair_session_t;

  crypto::cert_chain_t cert_chain;
  static std::string one_time_pin;
  static std::string otp_passphrase;
  static std::string otp_device_name;
  static std::chrono::time_point<std::chrono::steady_clock> otp_creation_time;

  class SunshineHTTPSServer: public SimpleWeb::ServerBase<SunshineHTTPS> {
  public:
    SunshineHTTPSServer(const std::string &certification_file, const std::string &private_key_file):
        ServerBase<SunshineHTTPS>::ServerBase(443),
        context(boost::asio::ssl::context::tls_server) {
      // Disabling TLS 1.0 and 1.1 (see RFC 8996)
      context.set_options(boost::asio::ssl::context::no_tlsv1);
      context.set_options(boost::asio::ssl::context::no_tlsv1_1);
      context.use_certificate_chain_file(certification_file);
      context.use_private_key_file(private_key_file, boost::asio::ssl::context::pem);
    }

    std::function<bool(std::shared_ptr<Request>, SSL*)> verify;
    std::function<void(std::shared_ptr<Response>, std::shared_ptr<Request>)> on_verify_failed;

  protected:
    boost::asio::ssl::context context;

    void after_bind() override {
      if (verify) {
        context.set_verify_mode(boost::asio::ssl::verify_peer | boost::asio::ssl::verify_fail_if_no_peer_cert | boost::asio::ssl::verify_client_once);
        context.set_verify_callback([](int verified, boost::asio::ssl::verify_context &ctx) {
          // To respond with an error message, a connection must be established
          return 1;
        });
      }
    }

    // This is Server<HTTPS>::accept() with SSL validation support added
    void accept() override {
      auto connection = create_connection(*io_service, context);

      acceptor->async_accept(connection->socket->lowest_layer(), [this, connection](const SimpleWeb::error_code &ec) {
        auto lock = connection->handler_runner->continue_lock();
        if (!lock) {
          return;
        }

        if (ec != SimpleWeb::error::operation_aborted) {
          this->accept();
        }

        auto session = std::make_shared<Session>(config.max_request_streambuf_size, connection);

        if (!ec) {
          boost::asio::ip::tcp::no_delay option(true);
          SimpleWeb::error_code ec;
          session->connection->socket->lowest_layer().set_option(option, ec);

          session->connection->set_timeout(config.timeout_request);
          session->connection->socket->async_handshake(boost::asio::ssl::stream_base::server, [this, session](const SimpleWeb::error_code &ec) {
            session->connection->cancel_timeout();
            auto lock = session->connection->handler_runner->continue_lock();
            if (!lock) {
              return;
            }
            if (!ec) {
              if (verify && !verify(session->request, session->connection->socket->native_handle())) {
                this->write(session, on_verify_failed);
              } else {
                this->read(session);
              }
            } else if (this->on_error) {
              this->on_error(session->request, ec);
            }
          });
        } else if (this->on_error) {
          this->on_error(session->request, ec);
        }
      });
    }
  };

  using https_server_t = SunshineHTTPSServer;
  using http_server_t = SimpleWeb::Server<SimpleWeb::HTTP>;

  struct conf_intern_t {
    std::string servercert;
    std::string pkey;
  } conf_intern;

  // uniqueID, session
  std::unordered_map<std::string, pair_session_t> map_id_sess;
#ifdef LUMA_MANAGED_UI
  std::recursive_mutex managed_pairing_mutex;
#endif
  client_t client_root;
  std::atomic<uint32_t> session_id_counter;

  using resp_https_t = std::shared_ptr<typename SimpleWeb::ServerBase<SunshineHTTPS>::Response>;
  using req_https_t = std::shared_ptr<typename SimpleWeb::ServerBase<SunshineHTTPS>::Request>;
  using resp_http_t = std::shared_ptr<typename SimpleWeb::ServerBase<SimpleWeb::HTTP>::Response>;
  using req_http_t = std::shared_ptr<typename SimpleWeb::ServerBase<SimpleWeb::HTTP>::Request>;

  enum class op_e {
    ADD,  ///< Add certificate
    REMOVE  ///< Remove certificate
  };

  std::string get_arg(const args_t &args, const char *name, const char *default_value) {
    auto it = args.find(name);
    if (it == std::end(args)) {
      if (default_value != NULL) {
        return std::string(default_value);
      }

      throw std::out_of_range(name);
    }
    return it->second;
  }

  // Helper function to extract command entries from a JSON object.
  cmd_list_t extract_command_entries(const nlohmann::json& j, const std::string& key) {
    cmd_list_t commands;

    // Check if the key exists in the JSON.
    if (j.contains(key)) {
      // Ensure that the value for the key is an array.
      try {
        for (const auto& item : j.at(key)) {
          try {
            // Extract "cmd" and "elevated" fields from the JSON object.
            std::string cmd = item.at("cmd").get<std::string>();
            bool elevated = util::get_non_string_json_value<bool>(item, "elevated", false);

            // Add the command entry to the list.
            commands.push_back({cmd, elevated});
          } catch (const std::exception& e) {
            BOOST_LOG(warning) << "Error parsing command entry: " << e.what();
          }
        }
      } catch (const std::exception &e) {
        BOOST_LOG(warning) << "Error retrieving key \"" << key << "\": " << e.what();
      }
    } else {
      BOOST_LOG(debug) << "Key \"" << key << "\" not found in the JSON.";
    }

    return commands;
  }

  void save_state() {
#ifdef LUMA_MANAGED_UI
    std::lock_guard native_client_lock(managed_pairing_mutex);
#endif
    nlohmann::json root = nlohmann::json::object();
    // If the state file exists, try to read it.
    if (fs::exists(config::nvhttp.file_state)) {
      try {
        std::ifstream in(config::nvhttp.file_state);
        in >> root;
      } catch (std::exception &e) {
        BOOST_LOG(error) << "Couldn't read "sv << config::nvhttp.file_state << ": "sv << e.what();
        return;
      }
    }

    // Erase any previous "root" key.
    root.erase("root");

    // Create a new "root" object and set the unique id.
    root["root"] = nlohmann::json::object();
    root["root"]["uniqueid"] = http::unique_id;

    client_t &client = client_root;
    nlohmann::json named_cert_nodes = nlohmann::json::array();

    std::unordered_set<std::string> unique_certs;
    std::unordered_map<std::string, int> name_counts;

    for (auto &named_cert_p : client.named_devices) {
      // Only add each unique certificate once.
      if (unique_certs.insert(named_cert_p->cert).second) {
        nlohmann::json named_cert_node = nlohmann::json::object();
        std::string base_name = named_cert_p->name;
        // Remove any pending id suffix (e.g., " (2)") if present.
        size_t pos = base_name.find(" (");
        if (pos != std::string::npos) {
          base_name = base_name.substr(0, pos);
        }
        int count = name_counts[base_name]++;
        std::string final_name = base_name;
        if (count > 0) {
          final_name += " (" + std::to_string(count + 1) + ")";
        }
        named_cert_node["name"] = final_name;
        named_cert_node["cert"] = named_cert_p->cert;
        named_cert_node["uuid"] = named_cert_p->uuid;
        named_cert_node["display_mode"] = named_cert_p->display_mode;
        named_cert_node["perm"] = static_cast<uint32_t>(named_cert_p->perm);
        named_cert_node["enable_legacy_ordering"] = named_cert_p->enable_legacy_ordering;
        named_cert_node["allow_client_commands"] = named_cert_p->allow_client_commands;
        named_cert_node["always_use_virtual_display"] = named_cert_p->always_use_virtual_display;

        // Add "do" commands if available.
        if (!named_cert_p->do_cmds.empty()) {
          nlohmann::json do_cmds_node = nlohmann::json::array();
          for (const auto &cmd : named_cert_p->do_cmds) {
            do_cmds_node.push_back(crypto::command_entry_t::serialize(cmd));
          }
          named_cert_node["do"] = do_cmds_node;
        }

        // Add "undo" commands if available.
        if (!named_cert_p->undo_cmds.empty()) {
          nlohmann::json undo_cmds_node = nlohmann::json::array();
          for (const auto &cmd : named_cert_p->undo_cmds) {
            undo_cmds_node.push_back(crypto::command_entry_t::serialize(cmd));
          }
          named_cert_node["undo"] = undo_cmds_node;
        }

        named_cert_nodes.push_back(named_cert_node);
      }
    }

    root["root"]["named_devices"] = named_cert_nodes;

    try {
      std::ofstream out(config::nvhttp.file_state);
      out << root.dump(4);  // Pretty-print with an indent of 4 spaces.
    } catch (std::exception &e) {
      BOOST_LOG(error) << "Couldn't write "sv << config::nvhttp.file_state << ": "sv << e.what();
      return;
    }
  }

  void load_state() {
#ifdef LUMA_MANAGED_UI
    std::lock_guard native_client_lock(managed_pairing_mutex);
#endif
    if (!fs::exists(config::nvhttp.file_state)) {
      BOOST_LOG(info) << "File "sv << config::nvhttp.file_state << " doesn't exist"sv;
      http::unique_id = uuid_util::uuid_t::generate().string();
      return;
    }

    nlohmann::json tree;
    try {
      std::ifstream in(config::nvhttp.file_state);
      in >> tree;
    } catch (std::exception &e) {
      BOOST_LOG(error) << "Couldn't read "sv << config::nvhttp.file_state << ": "sv << e.what();
      return;
    }

    // Check that the file contains a "root.uniqueid" value.
    if (!tree.contains("root") || !tree["root"].contains("uniqueid")) {
      http::uuid = uuid_util::uuid_t::generate();
      http::unique_id = http::uuid.string();
      return;
    }

    std::string uid = tree["root"]["uniqueid"];
    http::uuid = uuid_util::uuid_t::parse(uid);
    http::unique_id = uid;

    nlohmann::json root = tree["root"];
    client_t client;  // Local client to load into

    // Import from the old format if available.
    if (root.contains("devices")) {
      for (auto &device_node : root["devices"]) {
        // For each device, if there is a "certs" array, add a named certificate.
        if (device_node.contains("certs")) {
          for (auto &el : device_node["certs"]) {
            auto named_cert_p = std::make_shared<crypto::named_cert_t>();
            named_cert_p->name = "";
            named_cert_p->cert = el.get<std::string>();
            named_cert_p->uuid = uuid_util::uuid_t::generate().string();
            named_cert_p->display_mode = "";
            named_cert_p->perm = PERM::_all;
            named_cert_p->enable_legacy_ordering = true;
            named_cert_p->allow_client_commands = true;
#ifdef LUMA_MANAGED_UI
      // Luma clients get gaming controls immediately, never a transient admin grant.
      named_cert_p->perm = static_cast<PERM>((7u << 24) | (31u << 8));
      named_cert_p->allow_client_commands = false;
#endif
            named_cert_p->always_use_virtual_display = false;
            client.named_devices.emplace_back(named_cert_p);
          }
        }
      }
    }

    // Import from the new format.
    if (root.contains("named_devices")) {
      for (auto &el : root["named_devices"]) {
        auto named_cert_p = std::make_shared<crypto::named_cert_t>();
        named_cert_p->name = el.value("name", "");
        named_cert_p->cert = el.value("cert", "");
        named_cert_p->uuid = el.value("uuid", "");
        named_cert_p->display_mode = el.value("display_mode", "");
        named_cert_p->perm = (PERM)(util::get_non_string_json_value<uint32_t>(el, "perm", (uint32_t)PERM::_all)) & PERM::_all;
        named_cert_p->enable_legacy_ordering = el.value("enable_legacy_ordering", true);
        named_cert_p->allow_client_commands = el.value("allow_client_commands", true);
        named_cert_p->always_use_virtual_display = el.value("always_use_virtual_display", false);
        // Load command entries for "do" and "undo" keys.
        named_cert_p->do_cmds = extract_command_entries(el, "do");
        named_cert_p->undo_cmds = extract_command_entries(el, "undo");
        client.named_devices.emplace_back(named_cert_p);
      }
    }

    // Clear any existing certificate chain and add the imported certificates.
    cert_chain.clear();
    for (auto &named_cert : client.named_devices) {
      cert_chain.add(named_cert);
    }

    client_root = client;
  }

  void add_authorized_client(const p_named_cert_t& named_cert_p) {
#ifdef LUMA_MANAGED_UI
    std::lock_guard native_client_lock(managed_pairing_mutex);
    if(luma::trust_recovery::admission_blocked()){BOOST_LOG(warning)<<"Native certificate addition rejected while Host approval recovery is pending";return;}
#endif
    client_t &client = client_root;
    client.named_devices.push_back(named_cert_p);

#if defined SUNSHINE_TRAY && SUNSHINE_TRAY >= 1
    system_tray::update_tray_paired(named_cert_p->name);
#endif

    if (!config::sunshine.flags[config::flag::FRESH_STATE]) {
      save_state();
      load_state();
    }
  }

  std::shared_ptr<rtsp_stream::launch_session_t> make_launch_session(bool host_audio, bool input_only, const args_t &args, const crypto::named_cert_t* named_cert_p) {
    auto launch_session = std::make_shared<rtsp_stream::launch_session_t>();

    launch_session->id = ++session_id_counter;

    // If launched from client
    if (named_cert_p->uuid != http::unique_id) {
      auto rikey = util::from_hex_vec(get_arg(args, "rikey"), true);
      std::copy(rikey.cbegin(), rikey.cend(), std::back_inserter(launch_session->gcm_key));

      launch_session->host_audio = host_audio;

      // Encrypted RTSP is enabled with client reported corever >= 1
      auto corever = util::from_view(get_arg(args, "corever", "0"));
      if (corever >= 1) {
        launch_session->rtsp_cipher = crypto::cipher::gcm_t {
          launch_session->gcm_key, false
        };
        launch_session->rtsp_iv_counter = 0;
      }
      launch_session->rtsp_url_scheme = launch_session->rtsp_cipher ? "rtspenc://"s : "rtsp://"s;

      // Generate the unique identifiers for this connection that we will send later during RTSP handshake
      unsigned char raw_payload[8];
      RAND_bytes(raw_payload, sizeof(raw_payload));
      launch_session->av_ping_payload = util::hex_vec(raw_payload);
      RAND_bytes((unsigned char *) &launch_session->control_connect_data, sizeof(launch_session->control_connect_data));

      launch_session->iv.resize(16);
      uint32_t prepend_iv = util::endian::big<uint32_t>(util::from_view(get_arg(args, "rikeyid")));
      auto prepend_iv_p = (uint8_t *) &prepend_iv;
      std::copy(prepend_iv_p, prepend_iv_p + sizeof(prepend_iv), std::begin(launch_session->iv));
    }

    std::stringstream mode;
    if (named_cert_p->display_mode.empty()) {
      auto mode_str = get_arg(args, "mode", config::video.fallback_mode.c_str());
      mode = std::stringstream(mode_str);
      BOOST_LOG(info) << "Display mode for client ["sv << named_cert_p->name <<"] requested to ["sv << mode_str << ']';
    } else {
      mode = std::stringstream(named_cert_p->display_mode);
      BOOST_LOG(info) << "Display mode for client ["sv << named_cert_p->name <<"] overriden to ["sv << named_cert_p->display_mode << ']';
    }

    // Split mode by the char "x", to populate width/height/fps
    int x = 0;
    std::string segment;
    while (std::getline(mode, segment, 'x')) {
      if (x == 0) {
        launch_session->width = atoi(segment.c_str());
      }
      if (x == 1) {
        launch_session->height = atoi(segment.c_str());
      }
      if (x == 2) {
        auto fps = atof(segment.c_str());
        if (fps < 1000) {
          fps *= 1000;
        };
        launch_session->fps = (int)fps;
        break;
      }
      x++;
    }

    // Parsing have failed or missing components
    if (x != 2) {
      launch_session->width = 1920;
      launch_session->height = 1080;
      launch_session->fps = 60000; // 60fps * 1000 denominator
    }

    launch_session->device_name = named_cert_p->name.empty() ? "ApolloDisplay"s : named_cert_p->name;
    launch_session->unique_id = named_cert_p->uuid;
#ifdef LUMA_MANAGED_UI
    luma::start_failure::begin(launch_session->unique_id);
#endif
    launch_session->perm = named_cert_p->perm;
    launch_session->enable_sops = util::from_view(get_arg(args, "sops", "0"));
    launch_session->surround_info = util::from_view(get_arg(args, "surroundAudioInfo", "196610"));
    launch_session->surround_params = (get_arg(args, "surroundParams", ""));
    launch_session->gcmap = util::from_view(get_arg(args, "gcmap", "0"));
    launch_session->enable_hdr = util::from_view(get_arg(args, "hdrMode", "0"));
    launch_session->virtual_display = util::from_view(get_arg(args, "virtualDisplay", "0")) || named_cert_p->always_use_virtual_display;
    launch_session->scale_factor = util::from_view(get_arg(args, "scaleFactor", "100"));

    launch_session->client_do_cmds = named_cert_p->do_cmds;
    launch_session->client_undo_cmds = named_cert_p->undo_cmds;

    launch_session->input_only = input_only;

    return launch_session;
  }

  void remove_session(const pair_session_t &sess) {
    map_id_sess.erase(sess.client.uniqueID);
  }

  void fail_pair(pair_session_t &sess, pt::ptree &tree, const std::string status_msg) {
    tree.put("root.paired", 0);
    tree.put("root.<xmlattr>.status_code", 400);
    tree.put("root.<xmlattr>.status_message", status_msg);
    remove_session(sess);  // Security measure, delete the session when something went wrong and force a re-pair
    BOOST_LOG(warning) << "Pair attempt failed due to " << status_msg;
  }

  void getservercert(pair_session_t &sess, pt::ptree &tree, const std::string &pin) {
    if (sess.last_phase != PAIR_PHASE::NONE) {
      fail_pair(sess, tree, "Out of order call to getservercert");
      return;
    }
    sess.last_phase = PAIR_PHASE::GETSERVERCERT;

    if (sess.async_insert_pin.salt.size() < 32) {
      fail_pair(sess, tree, "Salt too short");
      return;
    }

    std::string_view salt_view {sess.async_insert_pin.salt.data(), 32};

    auto salt = util::from_hex<std::array<uint8_t, 16>>(salt_view, true);

    auto key = crypto::gen_aes_key(salt, pin);
    sess.cipher_key = std::make_unique<crypto::aes_t>(key);

    tree.put("root.paired", 1);
    tree.put("root.plaincert", util::hex_vec(conf_intern.servercert, true));
    tree.put("root.<xmlattr>.status_code", 200);
  }

  void clientchallenge(pair_session_t &sess, pt::ptree &tree, const std::string &challenge) {
    if (sess.last_phase != PAIR_PHASE::GETSERVERCERT) {
      fail_pair(sess, tree, "Out of order call to clientchallenge");
      return;
    }
    sess.last_phase = PAIR_PHASE::CLIENTCHALLENGE;

    if (!sess.cipher_key) {
      fail_pair(sess, tree, "Cipher key not set");
      return;
    }
    crypto::cipher::ecb_t cipher(*sess.cipher_key, false);

    std::vector<uint8_t> decrypted;
    cipher.decrypt(challenge, decrypted);

    auto x509 = crypto::x509(conf_intern.servercert);
    auto sign = crypto::signature(x509);
    auto serversecret = crypto::rand(16);

    decrypted.insert(std::end(decrypted), std::begin(sign), std::end(sign));
    decrypted.insert(std::end(decrypted), std::begin(serversecret), std::end(serversecret));

    auto hash = crypto::hash({(char *) decrypted.data(), decrypted.size()});
    auto serverchallenge = crypto::rand(16);

    std::string plaintext;
    plaintext.reserve(hash.size() + serverchallenge.size());

    plaintext.insert(std::end(plaintext), std::begin(hash), std::end(hash));
    plaintext.insert(std::end(plaintext), std::begin(serverchallenge), std::end(serverchallenge));

    std::vector<uint8_t> encrypted;
    cipher.encrypt(plaintext, encrypted);

    sess.serversecret = std::move(serversecret);
    sess.serverchallenge = std::move(serverchallenge);

    tree.put("root.paired", 1);
    tree.put("root.challengeresponse", util::hex_vec(encrypted, true));
    tree.put("root.<xmlattr>.status_code", 200);
  }

  void serverchallengeresp(pair_session_t &sess, pt::ptree &tree, const std::string &encrypted_response) {
    if (sess.last_phase != PAIR_PHASE::CLIENTCHALLENGE) {
      fail_pair(sess, tree, "Out of order call to serverchallengeresp");
      return;
    }
    sess.last_phase = PAIR_PHASE::SERVERCHALLENGERESP;

    if (!sess.cipher_key || sess.serversecret.empty()) {
      fail_pair(sess, tree, "Cipher key or serversecret not set");
      return;
    }

    std::vector<uint8_t> decrypted;
    crypto::cipher::ecb_t cipher(*sess.cipher_key, false);

    cipher.decrypt(encrypted_response, decrypted);

    sess.clienthash = std::move(decrypted);

    auto serversecret = sess.serversecret;
    auto sign = crypto::sign256(crypto::pkey(conf_intern.pkey), serversecret);

    serversecret.insert(std::end(serversecret), std::begin(sign), std::end(sign));

    tree.put("root.pairingsecret", util::hex_vec(serversecret, true));
    tree.put("root.paired", 1);
    tree.put("root.<xmlattr>.status_code", 200);
  }

  void clientpairingsecret(pair_session_t &sess, pt::ptree &tree, const std::string &client_pairing_secret) {
    if (sess.last_phase != PAIR_PHASE::SERVERCHALLENGERESP) {
      fail_pair(sess, tree, "Out of order call to clientpairingsecret");
      return;
    }
    sess.last_phase = PAIR_PHASE::CLIENTPAIRINGSECRET;

    auto &client = sess.client;

    if (client_pairing_secret.size() <= 16) {
      fail_pair(sess, tree, "Client pairing secret too short");
      return;
    }

    std::string_view secret {client_pairing_secret.data(), 16};
    std::string_view sign {client_pairing_secret.data() + secret.size(), client_pairing_secret.size() - secret.size()};

    auto x509 = crypto::x509(client.cert);
    if (!x509) {
      fail_pair(sess, tree, "Invalid client certificate");
      return;
    }
    auto x509_sign = crypto::signature(x509);

    std::string data;
    data.reserve(sess.serverchallenge.size() + x509_sign.size() + secret.size());

    data.insert(std::end(data), std::begin(sess.serverchallenge), std::end(sess.serverchallenge));
    data.insert(std::end(data), std::begin(x509_sign), std::end(x509_sign));
    data.insert(std::end(data), std::begin(secret), std::end(secret));

    auto hash = crypto::hash(data);

    // if hash not correct, probably MITM
    bool same_hash = hash.size() == sess.clienthash.size() && std::equal(hash.begin(), hash.end(), sess.clienthash.begin());
    auto verify = crypto::verify256(crypto::x509(client.cert), secret, sign);
    if (same_hash && verify) {
      tree.put("root.paired", 1);

      auto named_cert_p = std::make_shared<crypto::named_cert_t>();
      named_cert_p->name = client.name;
      for (char& c : named_cert_p->name) {
        if (c == '(') c = '[';
        else if (c == ')') c = ']';
      }
      named_cert_p->cert = std::move(client.cert);
      named_cert_p->uuid = uuid_util::uuid_t::generate().string();
      // If the device is the first one paired with the server, assign full permission.
      if (client_root.named_devices.empty()) {
        named_cert_p->perm = PERM::_all;
      } else {
        named_cert_p->perm = PERM::_default;
      }

      named_cert_p->enable_legacy_ordering = true;
      named_cert_p->allow_client_commands = true;
      named_cert_p->always_use_virtual_display = false;

      // Keep sess alive until the single remove_session() below. Erasing here
      // leaves its client.uniqueID dangling when that cleanup hashes it again.
      add_authorized_client(named_cert_p);
    } else {
      tree.put("root.paired", 0);
      BOOST_LOG(warning) << "Pair attempt failed due to same_hash: " << same_hash << ", verify: " << verify;
    }

    remove_session(sess);
    tree.put("root.<xmlattr>.status_code", 200);
  }

  template<class T>
  struct tunnel;

  template<>
  struct tunnel<SunshineHTTPS> {
    static auto constexpr to_string = "HTTPS"sv;
  };

  template<>
  struct tunnel<SimpleWeb::HTTP> {
    static auto constexpr to_string = "NONE"sv;
  };

  inline crypto::named_cert_t* get_verified_cert(req_https_t request) {
    return (crypto::named_cert_t*)request->userp.get();
  }

  template <class T>
  void print_req(std::shared_ptr<typename SimpleWeb::ServerBase<T>::Request> request) {
    BOOST_LOG(debug) << "TUNNEL :: "sv << tunnel<T>::to_string;

    BOOST_LOG(debug) << "METHOD :: "sv << request->method;
    BOOST_LOG(debug) << "DESTINATION :: "sv << request->path;

    for (auto &[name, val] : request->header) {
      BOOST_LOG(debug) << name << " -- " << val;
    }

    BOOST_LOG(debug) << " [--] "sv;

    for (auto &[name, val] : request->parse_query_string()) {
      BOOST_LOG(debug) << name << " -- " << val;
    }

    BOOST_LOG(debug) << " [--] "sv;
  }

  template<class T>
  void not_found(std::shared_ptr<typename SimpleWeb::ServerBase<T>::Response> response, std::shared_ptr<typename SimpleWeb::ServerBase<T>::Request> request) {
    print_req<T>(request);

    pt::ptree tree;
    tree.put("root.<xmlattr>.status_code", 404);

    std::ostringstream data;

    pt::write_xml(data, tree);
    response->write(SimpleWeb::StatusCode::client_error_not_found, data.str());
    response->close_connection_after_response = true;
  }

#ifdef LUMA_MANAGED_UI
  static bool managed_waiting(const pair_session_t &session) {
    const auto &response = session.async_insert_pin.response;
    return session.last_phase == PAIR_PHASE::NONE &&
      ((response.has_left() && response.left()) || (response.has_right() && response.right()));
  }
  static void managed_reject(pair_session_t &session) {
    const std::string xml = "<root status_code=\"408\" status_message=\"Pairing request ended\"><paired>0</paired></root>";
    auto &response = session.async_insert_pin.response;
    try {
      if (response.has_left() && response.left()) response.left()->write(xml);
      else if (response.has_right() && response.right()) response.right()->write(xml);
    } catch (...) { /* A cancelled Mac may already have closed its socket. */ }
  }
  static void expire_managed_pairing() {
    const auto now = std::chrono::steady_clock::now();
    for (auto it = map_id_sess.begin(); it != map_id_sess.end();) {
      if (now - it->second.managed_created >= std::chrono::seconds(120)) {
        managed_reject(it->second);
        it = map_id_sess.erase(it);
      } else ++it;
    }
  }
#endif

  template <class T>
  void pair(std::shared_ptr<typename SimpleWeb::ServerBase<T>::Response> response, std::shared_ptr<typename SimpleWeb::ServerBase<T>::Request> request) {
#ifdef LUMA_MANAGED_UI
    std::lock_guard<std::recursive_mutex> lock(managed_pairing_mutex);
#endif
    print_req<T>(request);

    pt::ptree tree;

    auto fg = util::fail_guard([&]() {
      std::ostringstream data;

      pt::write_xml(data, tree);
      response->write(data.str());
      response->close_connection_after_response = true;
    });

#ifdef LUMA_MANAGED_UI
    if(luma::trust_recovery::admission_blocked()) {
      tree.put("root.<xmlattr>.status_code",503);
      tree.put("root.<xmlattr>.status_message","Host approval recovery is pending");
      return;
    }
#endif

    if (!config::sunshine.enable_pairing) {
      tree.put("root.<xmlattr>.status_code", 403);
      tree.put("root.<xmlattr>.status_message", "Pairing is disabled for this instance");

      return;
    }

    auto args = request->parse_query_string();
    if (args.find("uniqueid"s) == std::end(args)) {
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", "Missing uniqueid parameter");

      return;
    }

    auto uniqID {get_arg(args, "uniqueid")};

    args_t::const_iterator it;
    if (it = args.find("phrase"); it != std::end(args)) {
      if (it->second == "getservercert"sv) {
#ifdef LUMA_MANAGED_UI
        expire_managed_pairing();
        // One explicit approval at a time. Never approve an arbitrary first map entry.
        for (const auto &[id, pending] : map_id_sess) {
          if (id != uniqID && managed_waiting(pending)) {
            tree.put("root.<xmlattr>.status_code", 503);
            tree.put("root.<xmlattr>.status_message", "Another Mac is waiting for approval");
            return;
          }
        }
        if (auto old = map_id_sess.find(uniqID); old != map_id_sess.end()) {
          managed_reject(old->second);
          map_id_sess.erase(old);
        }
#endif
        pair_session_t sess;
#ifdef LUMA_MANAGED_UI
        sess.managed_request_id = uuid_util::uuid_t::generate().string();
#endif

        auto deviceName { get_arg(args, "devicename") };

        if (deviceName == "roth"sv) {
          deviceName = "Legacy Moonlight Client";
        }

        sess.client.uniqueID = std::move(uniqID);
        sess.client.name = std::move(deviceName);
        sess.client.cert = util::from_hex_vec(get_arg(args, "clientcert"), true);

        BOOST_LOG(debug) << sess.client.cert;
        auto ptr = map_id_sess.emplace(sess.client.uniqueID, std::move(sess)).first;

        ptr->second.async_insert_pin.salt = std::move(get_arg(args, "salt"));

        auto it = args.find("otpauth");
        if (it != std::end(args)) {
          if (one_time_pin.empty() || (std::chrono::steady_clock::now() - otp_creation_time > OTP_EXPIRE_DURATION)) {
            one_time_pin.clear();
            otp_passphrase.clear();
            otp_device_name.clear();
            tree.put("root.<xmlattr>.status_code", 503);
            tree.put("root.<xmlattr>.status_message", "OTP auth not available.");
          } else {
            auto hash = util::hex(crypto::hash(one_time_pin + ptr->second.async_insert_pin.salt + otp_passphrase), true);

            if (hash.to_string_view() == it->second) {

              if (!otp_device_name.empty()) {
                ptr->second.client.name = std::move(otp_device_name);
              }

              getservercert(ptr->second, tree, one_time_pin);

              one_time_pin.clear();
              otp_passphrase.clear();
              otp_device_name.clear();
              return;
            }
          }

          // Always return positive, attackers will fail in the next steps.
          getservercert(ptr->second, tree, crypto::rand(16));
          return;
        }

        if (config::sunshine.flags[config::flag::PIN_STDIN]) {
          std::string pin;

          std::cout << "Please insert pin: "sv;
          std::getline(std::cin, pin);

          getservercert(ptr->second, tree, pin);
        } else {
#if defined SUNSHINE_TRAY && SUNSHINE_TRAY >= 1
          system_tray::update_tray_require_pin();
#endif
          ptr->second.async_insert_pin.response = std::move(response);

          fg.disable();
          return;
        }
      } else if (it->second == "pairchallenge"sv) {
        tree.put("root.paired", 1);
        tree.put("root.<xmlattr>.status_code", 200);
        return;
      }
    }

    auto sess_it = map_id_sess.find(uniqID);
    if (sess_it == std::end(map_id_sess)) {
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", "Invalid uniqueid");

      return;
    }

    if (it = args.find("clientchallenge"); it != std::end(args)) {
      auto challenge = util::from_hex_vec(it->second, true);
      clientchallenge(sess_it->second, tree, challenge);
    } else if (it = args.find("serverchallengeresp"); it != std::end(args)) {
      auto encrypted_response = util::from_hex_vec(it->second, true);
      serverchallengeresp(sess_it->second, tree, encrypted_response);
    } else if (it = args.find("clientpairingsecret"); it != std::end(args)) {
      auto pairingsecret = util::from_hex_vec(it->second, true);
      clientpairingsecret(sess_it->second, tree, pairingsecret);
    } else {
      tree.put("root.<xmlattr>.status_code", 404);
      tree.put("root.<xmlattr>.status_message", "Invalid pairing request");
    }
  }

  static bool complete_pin(pair_session_t &sess, std::string pin, std::string name) {
    pt::ptree tree;

    // ensure pin is 4 digits
    if (pin.size() != 4) {
      tree.put("root.paired", 0);
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put(
        "root.<xmlattr>.status_message",
        "Pin must be 4 digits, " + std::to_string(pin.size()) + " provided"
      );
      return false;
    }

    // ensure all pin characters are numeric
    if (!std::all_of(pin.begin(), pin.end(), ::isdigit)) {
      tree.put("root.paired", 0);
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", "Pin must be numeric");
      return false;
    }

    getservercert(sess, tree, pin);

    if (!name.empty()) {
      sess.client.name = name;
    }

    // response to the request for pin
    std::ostringstream data;
    pt::write_xml(data, tree);

    auto &async_response = sess.async_insert_pin.response;
    if (async_response.has_left() && async_response.left()) {
      async_response.left()->write(data.str());
    } else if (async_response.has_right() && async_response.right()) {
      async_response.right()->write(data.str());
    } else {
      return false;
    }

    // reset async_response
    async_response = std::decay_t<decltype(async_response.left())>();
    // response to the current request
    return true;
  }

  bool pin(std::string pin, std::string name) {
#ifdef LUMA_MANAGED_UI
    std::lock_guard<std::recursive_mutex> lock(managed_pairing_mutex);
    expire_managed_pairing();
#endif
    if (map_id_sess.empty()) return false;
    return complete_pin(std::begin(map_id_sess)->second, std::move(pin), std::move(name));
  }
#ifdef LUMA_MANAGED_UI
  // DER identity, never PEM textual bytes. Only exposed by authenticated loopback APIs.
  std::string managed_certificate_fingerprint(const std::string &pem) {
    auto certificate = crypto::x509(pem);
    if (!certificate) return {};
    unsigned char bytes[EVP_MAX_MD_SIZE];
    unsigned int count = 0;
    if (X509_digest(certificate.get(), EVP_sha256(), bytes, &count) != 1 || count != 32) return {};
    auto fingerprint = util::hex_vec(bytes, bytes + count, true);
    std::transform(fingerprint.begin(),fingerprint.end(),fingerprint.begin(),[](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return fingerprint;
  }
  nlohmann::json managed_pairing_status() {
    std::lock_guard<std::recursive_mutex> lock(managed_pairing_mutex);
    expire_managed_pairing();
    nlohmann::json result = {{"status",true},{"pending",false}};
    for (const auto &[id, session] : map_id_sess) {
      if (!managed_waiting(session)) continue;
      const auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - session.managed_created).count();
      result["pending"] = true;
      result["request_id"] = session.managed_request_id;
      result["client_certificate_sha256"] = managed_certificate_fingerprint(session.client.cert);
      // Device names arrive before authentication; keep the pending UI neutral.
      result["device_name"] = "Your Mac";
      result["expires_in"] = std::max<int64_t>(0,120-elapsed);
      break;
    }
    return result;
  }
  bool approve_managed_pairing(const std::string &request_id, std::string pin, std::string name, const std::string &certificate_sha256) {
    std::lock_guard<std::recursive_mutex> lock(managed_pairing_mutex);
    if(luma::trust_recovery::admission_blocked())return false;
    expire_managed_pairing();
    if (pin.size() != 4 || !std::all_of(pin.begin(),pin.end(),[](unsigned char c) { return c >= '0' && c <= '9'; })) return false;
    for (auto &[id, session] : map_id_sess) {
      if (session.managed_request_id == request_id && managed_waiting(session) &&
          (certificate_sha256.empty() || (certificate_sha256.size() == 64 && managed_certificate_fingerprint(session.client.cert) == certificate_sha256)))
        return complete_pin(session,std::move(pin),std::move(name));
    }
    return false;
  }
  bool cancel_managed_pairing(const std::string &request_id) {
    std::lock_guard<std::recursive_mutex> lock(managed_pairing_mutex);
    for (auto it = map_id_sess.begin(); it != map_id_sess.end(); ++it) {
      if (it->second.managed_request_id == request_id && managed_waiting(it->second)) {
        managed_reject(it->second);
        map_id_sess.erase(it);
        return true;
      }
    }
    return false;
  }
#endif

  template<class T>
  void serverinfo(std::shared_ptr<typename SimpleWeb::ServerBase<T>::Response> response, std::shared_ptr<typename SimpleWeb::ServerBase<T>::Request> request) {
    print_req<T>(request);

    int pair_status = 0;
    if constexpr (std::is_same_v<SunshineHTTPS, T>) {
      auto args = request->parse_query_string();
      auto clientID = args.find("uniqueid"s);

      if (clientID != std::end(args)) {
        pair_status = 1;
      }
    }

    auto local_endpoint = request->local_endpoint();

    pt::ptree tree;

    tree.put("root.<xmlattr>.status_code", 200);
    tree.put("root.hostname", config::nvhttp.sunshine_name);

    tree.put("root.appversion", VERSION);
    tree.put("root.GfeVersion", GFE_VERSION);
    tree.put("root.uniqueid", http::unique_id);
    tree.put("root.HttpsPort", net::map_port(PORT_HTTPS));
    tree.put("root.ExternalPort", net::map_port(PORT_HTTP));
    tree.put("root.MaxLumaPixelsHEVC", video::active_hevc_mode > 1 ? "1869449984" : "0");

    // Only include the MAC address for requests sent from paired clients over HTTPS.
    // For HTTP requests, use a placeholder MAC address that Moonlight knows to ignore.
    if constexpr (std::is_same_v<SunshineHTTPS, T>) {
      tree.put("root.mac", platf::get_mac_address(net::addr_to_normalized_string(local_endpoint.address())));

      auto named_cert_p = get_verified_cert(request);
      if (!!(named_cert_p->perm & PERM::server_cmd)) {
        pt::ptree& root_node = tree.get_child("root");

        if (config::sunshine.server_cmds.size() > 0) {
          // Broadcast server_cmds
          for (const auto& cmd : config::sunshine.server_cmds) {
            pt::ptree cmd_node;
            cmd_node.put_value(cmd.cmd_name);
            root_node.push_back(std::make_pair("ServerCommand", cmd_node));
          }
        }
      } else {
        BOOST_LOG(debug) << "Permission Get ServerCommand denied for [" << named_cert_p->name << "] (" << (uint32_t)named_cert_p->perm << ")";
      }

      tree.put("root.Permission", std::to_string((uint32_t)named_cert_p->perm));

    #ifdef _WIN32
      tree.put("root.VirtualDisplayCapable", true);
      if (!!(named_cert_p->perm & PERM::_all_actions)) {
        tree.put("root.VirtualDisplayDriverReady", proc::vDisplayDriverStatus == VDISPLAY::DRIVER_STATUS::OK);
      } else {
        tree.put("root.VirtualDisplayDriverReady", true);
      }
    #endif
    } else {
      tree.put("root.mac", "00:00:00:00:00:00");
      tree.put("root.Permission", "0");
    }

    // Moonlight clients track LAN IPv6 addresses separately from LocalIP which is expected to
    // always be an IPv4 address. If we return that same IPv6 address here, it will clobber the
    // stored LAN IPv4 address. To avoid this, we need to return an IPv4 address in this field
    // when we get a request over IPv6.
    //
    // HACK: We should return the IPv4 address of local interface here, but we don't currently
    // have that implemented. For now, we will emulate the behavior of GFE+GS-IPv6-Forwarder,
    // which returns 127.0.0.1 as LocalIP for IPv6 connections. Moonlight clients with IPv6
    // support know to ignore this bogus address.
    if (local_endpoint.address().is_v6() && !local_endpoint.address().to_v6().is_v4_mapped()) {
      tree.put("root.LocalIP", "127.0.0.1");
    } else {
      tree.put("root.LocalIP", net::addr_to_normalized_string(local_endpoint.address()));
    }

    uint32_t codec_mode_flags = SCM_H264;
    if (video::last_encoder_probe_supported_yuv444_for_codec[0]) {
      codec_mode_flags |= SCM_H264_HIGH8_444;
    }
    if (video::active_hevc_mode >= 2) {
      codec_mode_flags |= SCM_HEVC;
      if (video::last_encoder_probe_supported_yuv444_for_codec[1]) {
        codec_mode_flags |= SCM_HEVC_REXT8_444;
      }
    }
    if (video::active_hevc_mode >= 3) {
      codec_mode_flags |= SCM_HEVC_MAIN10;
      if (video::last_encoder_probe_supported_yuv444_for_codec[1]) {
        codec_mode_flags |= SCM_HEVC_REXT10_444;
      }
    }
    if (video::active_av1_mode >= 2) {
      codec_mode_flags |= SCM_AV1_MAIN8;
      if (video::last_encoder_probe_supported_yuv444_for_codec[2]) {
        codec_mode_flags |= SCM_AV1_HIGH8_444;
      }
    }
    if (video::active_av1_mode >= 3) {
      codec_mode_flags |= SCM_AV1_MAIN10;
      if (video::last_encoder_probe_supported_yuv444_for_codec[2]) {
        codec_mode_flags |= SCM_AV1_HIGH10_444;
      }
    }
    tree.put("root.ServerCodecModeSupport", codec_mode_flags);

    tree.put("root.PairStatus", pair_status);

    if constexpr (std::is_same_v<SunshineHTTPS, T>) {
      int current_appid = proc::proc.running();
      // When input only mode is enabled, the only resume method should be launching the same app again.
      if (config::input.enable_input_only_mode && current_appid != proc::input_only_app_id) {
        current_appid = 0;
      }
      tree.put("root.currentgame", current_appid);
      tree.put("root.currentgameuuid", proc::proc.get_running_app_uuid());
      tree.put("root.state", current_appid > 0 ? "SUNSHINE_SERVER_BUSY" : "SUNSHINE_SERVER_FREE");
    } else {
      tree.put("root.currentgame", 0);
      tree.put("root.currentgameuuid", "");
      tree.put("root.state", "SUNSHINE_SERVER_FREE");
    }

    std::ostringstream data;

    pt::write_xml(data, tree);
    response->write(data.str());
    response->close_connection_after_response = true;
  }

#ifdef LUMA_MANAGED_UI
  std::atomic<std::shared_ptr<luma::start_intent::journal>> scoped_start_journal;
  std::shared_ptr<luma::start_intent::journal> managed_start_journal() {
    return scoped_start_journal.load();
  }
  void initialize_start_journal() {
    // main invokes this before constructing/listening on native protocol servers and
    // before starting cleanup/expiry workers. Never replace a published owner.
    if(managed_start_journal()){BOOST_LOG(error)<<"Luma start journal already initialized.";return;}
    auto file=std::make_shared<luma::start_intent::journal_file>(fs::path(config::nvhttp.file_state).parent_path());
    auto journal=std::make_shared<luma::start_intent::journal>(uuid_util::uuid_t::generate().string(),[file](const std::string& bytes){return file->write(bytes);});
    std::string bytes;
    const bool exclusive_read=file->read(bytes); // read succeeds only while the file adapter owns its exclusive lock.
    bool quiescent=false,runtime_quiescent=false;
    {
      std::lock_guard lock(proc::managed_session.mutex);
      const auto current=proc::managed_session.snapshot();
      std::error_code error;
      const auto lease=fs::symlink_status(luma::display_guard::file(),error);
      const bool lease_absent=lease.type()==fs::file_type::not_found &&
        (!error||error==std::errc::no_such_file_or_directory);
      runtime_quiescent=current.session.empty()&&current.app.empty()&&current.app_id.empty()&&current.owner.empty()&&
        !proc::managed_session.closing&&!proc::managed_session.preparing_display&&!proc::managed_session.close_recovery_pending&&
        proc::managed_session.start_operation.empty()&&proc::managed_session.close_operation.empty()&&
        proc::managed_session.closing_session.empty()&&proc::managed_session.closing_owner.empty()&&
        proc::managed_session.recovery_session.empty()&&proc::managed_session.recovery_owner.empty()&&
        proc::managed_session.start_effects.quiescent()&&!rtsp_stream::active_or_draining()&&
        luma::display_guard::active_token.empty()&&luma::display_guard::active_owner.empty();
      quiescent=runtime_quiescent&&lease_absent;
    }
    // No lifecycle lock survives durable I/O. Admission is still unpublished,
    // so no claim/reservation can race this one startup-only normalization.
    luma::start_intent::journal::startup_recovery proof{exclusive_read,!managed_start_journal(),quiescent};
#if defined(_WIN32)
    // Existing exclusive file owner + unpublished/quiescent native runtime.
    // Missing legacy operation/revision is never reconstructed from the row.
    auto completed=exclusive_read&&runtime_quiescent&&!managed_start_journal()?luma::display_guard::pin_completed_release():nullptr;
    if(completed){
      auto completion=completed->proof;completion.exclusive_writer=exclusive_read;
      completion.admission_closed=!managed_start_journal();completion.runtime_quiescent=runtime_quiescent;
      proof.completed_release=std::move(completion);proof.completed_pin=completed;
    }
#endif
    if(!exclusive_read||!journal->load(bytes,proof))BOOST_LOG(error)<<"Luma start journal unavailable; participating starts fail closed.";
    scoped_start_journal.store(std::move(journal));
  }
  std::optional<std::string> managed_start_owner(const std::string& fingerprint,bool launch_permission) {
    if(fingerprint.size()!=64||fingerprint.find_first_not_of("0123456789abcdef")!=std::string::npos)return {};
    std::lock_guard lock(managed_pairing_mutex);
    for(const auto& cert:client_root.named_devices) {
      if(managed_certificate_fingerprint(cert->cert)!=fingerprint)continue;
      if(!(cert->perm&(launch_permission?PERM::launch:PERM::_allow_view)))return {};
      if(!luma::start_intent::native_uuid(cert->uuid))return {};
      return cert->uuid;
    }
    return {};
  }
  std::mutex unknown_start_effects_mutex;
  std::set<std::string> unknown_start_effects;
  bool unknown_start_effects_overflow=false;
  void managed_start_effect_unknown(const luma::start_intent::scope& owner){
    if(owner.empty())return;std::lock_guard lock(unknown_start_effects_mutex);
    if(unknown_start_effects.size()>=32)unknown_start_effects_overflow=true;
    else unknown_start_effects.insert(owner.client+owner.operation);
  }
  bool start_effects_known(const luma::start_intent::scope& owner){
    std::lock_guard lock(unknown_start_effects_mutex);
    return !unknown_start_effects_overflow&&!unknown_start_effects.count(owner.client+owner.operation);
  }
  bool managed_client_allowed(const std::string& client) {
    if(luma::trust_recovery::admission_blocked())return false;
    std::lock_guard lock(managed_pairing_mutex);
    for(const auto& cert:client_root.named_devices)
      if(cert->uuid==client)return bool(cert->perm&PERM::_allow_view);
    return false;
  }
  bool managed_request_allowed(req_https_t request) {
    if(luma::trust_recovery::admission_blocked())return false;
    std::lock_guard lock(managed_pairing_mutex);
    auto presented=std::static_pointer_cast<crypto::named_cert_t>(request->userp);
    auto current=luma::trust_recovery::current_client(client_root.named_devices,presented);
    if(!current)return false;
    request->userp=current; // Refresh permissions; cached TLS is not authority.
    return true;
  }
  bool managed_start_allowed(const luma::start_intent::scope& scope,const std::string& legacy_client) {
    if(luma::trust_recovery::admission_blocked())return false;
    if(!luma::driver_gate::available())return false;
    auto journal=managed_start_journal();
    if(scope.empty())return journal&&!legacy_client.empty()&&luma::start_intent::legacy_effect(*journal,legacy_client)&&managed_client_allowed(legacy_client);
    if(!journal||!luma::start_intent::owned_effect(*journal,scope)||!start_effects_known(scope))return false;
    const auto intent=journal->intent(scope.client,scope.operation);if(!intent)return false;
    if(intent->kind=="existing"){
      std::lock_guard lifecycle(proc::managed_session.mutex);
      const auto proof=proc::managed_session.start_effects.existing_proof(scope);
      if(!proof||!proof->valid())return false;
    }
    std::lock_guard lock(managed_pairing_mutex);
    for(const auto& cert:client_root.named_devices)if(cert->uuid==scope.client)
      return bool(cert->perm&((intent->kind=="play"||intent->kind=="existing")?PERM::launch:PERM::_allow_view));
    return false;
  }
  bool bind_start_lease(const luma::start_intent::scope& scope,const std::string& lease) {
    if(scope.empty())return true;auto journal=managed_start_journal();if(!journal)return false;
    const auto result=journal->bind_lease(scope.client,scope.operation,scope.session,scope.app,scope.stream,lease);
    return result.outcome=="accepted"||result.outcome=="noChange";
  }
  // One bounded recovery worker. Cancel/query remain independent of lifecycle,
  // driver and RTSP joins. Intent acceptance never waits for this worker.
  class scoped_cleanup_worker {
    std::mutex mutex;std::condition_variable wake;struct work {luma::start_intent::scope owner;std::optional<luma::start_intent::journal::release_binding> completion{};bool preserved=false;};
    std::deque<work> queue;
    // Bounded in-flight identities only; no durable authority or second owner.
    std::map<std::pair<std::string,std::string>,luma::start_intent::journal::release_binding> completed_bindings;
    luma::start_intent::cleanup_exclusion pending;bool stopping=false;std::thread worker;
    static void drain(const luma::start_intent::scope& owner) {
      auto journal=managed_start_journal();if(!journal)return;
      bool no_effects=false,preserved_before_effects=false;
      {
        std::unique_lock<std::recursive_mutex> lifecycle(proc::managed_session.mutex,std::defer_lock);
        const auto deadline=std::chrono::steady_clock::now()+5s;
        while(!lifecycle.try_lock()){if(std::chrono::steady_clock::now()>=deadline){(void)journal->finish(owner.client,owner.operation,false,true,"recoveryPending");return;}std::this_thread::sleep_for(25ms);}
        no_effects=proc::managed_session.start_effects.withdraw_before_effects(owner);
        preserved_before_effects=!proc::proc.get_running_app_uuid().empty();
      }
      if(no_effects){
        auto result=journal->finish_no_effects(owner.client,owner.operation,owner.session,owner.app,owner.stream,preserved_before_effects);
        if(result.state=="cancelled"&&result.cleanup=="none"){
          std::lock_guard lifecycle(proc::managed_session.mutex);
          proc::managed_session.start_effects.release_terminal(owner);
          if(proc::managed_session.start_operation==owner.operation)proc::managed_session.start_operation.clear();
        }
        return;
      }
      if(!rtsp_stream::cancel_start(owner)){(void)journal->finish(owner.client,owner.operation,false,true,"recoveryPending");return;}
      if(!start_effects_known(owner)){(void)journal->finish(owner.client,owner.operation,false,true,"recoveryPending");return;}
      bool verified=false,game_preserved=false;std::string reason="recoveryPending";
      {
        std::unique_lock<std::recursive_mutex> lifecycle(proc::managed_session.mutex,std::defer_lock);
        const auto deadline=std::chrono::steady_clock::now()+5s;
        while(!lifecycle.try_lock()){if(std::chrono::steady_clock::now()>=deadline){(void)journal->finish(owner.client,owner.operation,false,true,"recoveryPending");return;}std::this_thread::sleep_for(25ms);}
        auto current=proc::managed_session.snapshot();
        const luma::display_owner display{owner.session,owner.app,owner.client,owner.stream};
        if(current.session!=owner.session||current.app!=owner.app||current.owner!=owner.client){lifecycle.unlock();(void)journal->finish(owner.client,owner.operation,false,true,"recoveryPending");return;}
        game_preserved=proc::proc.get_running_app_uuid()==owner.app;
#if defined(_WIN32)
        const auto state=journal->query(owner.client,owner.operation);
        // Never substitute the currently active lease for a missing journal
        // token. Exact persisted full owner permits crash-gap reconciliation.
        if(luma::display_guard::active_owner!=display && !luma::display_guard::active_token.empty()){reason="recoveryPending";}
        else if(!state.lease.empty()&&state.lease!=luma::display_guard::active_token&&!luma::display_guard::active_token.empty()){reason="recoveryPending";}
        else if(luma::display_guard::active_token.empty()){
          if(!fs::exists(luma::display_guard::file())){
            verified=true;reason="none";
            if(proc::proc.finish_empty_desktop(display))game_preserved=false;
          }else reason="recoveryPending";
        }else if(config::video.dd.configuration_option==config::video_t::dd_t::config_option_e::ensure_only_display && state.state!="cancelling"){
          // The new physical-return privacy policy requires explicit approval.
          // Do not reactivate physical monitors or introduce workstation locks.
          reason="privacyApprovalRequired";
        }else{
          try{
            const auto lease=luma::display_guard::read();
            luma::display_guard::topology baseline;
            baseline.paths=luma::display_guard::unpack<DISPLAYCONFIG_PATH_INFO>(lease.at("paths"));
            baseline.modes=luma::display_guard::unpack<DISPLAYCONFIG_MODE_INFO>(lease.at("modes"));
            auto ticket=luma::display_guard::pending_release();
            (void)proc::proc.release_display(display);
            lifecycle.unlock();luma::display_guard::await_release(ticket,6000);lifecycle.lock();
            auto now=proc::managed_session.snapshot();
            if(now.session==owner.session&&now.app==owner.app&&now.owner==owner.client&&
               ticket&&ticket->owner==display&&(!state.lease.empty()?ticket->token==state.lease:true)&&
               luma::display_guard::matches(baseline,luma::display_guard::query())&&
               (!lease.value("bound",false)||luma::display_guard::owned_target_presence(lease)==luma::display_recovery::target_presence::absent)&&
               proc::proc.release_display(display)){
              verified=true;
              // This existing guard can clear only an exact idle Desktop.
              if(proc::proc.finish_empty_desktop(display))game_preserved=false;
            }
          }catch(...){reason="displayRestoreFailed";}
        }
#endif
        if(verified&&proc::managed_session.start_operation==owner.operation){proc::managed_session.start_operation.clear();proc::managed_session.start_effects.release_terminal(owner);}
      }
      (void)journal->finish(owner.client,owner.operation,verified,game_preserved,reason);
    }
    void drain_completed(const luma::start_intent::journal::release_binding&binding,bool preserved) {
#if defined(_WIN32)
      auto journal=managed_start_journal();if(!journal)return;
      const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(6);
      for(;;){
        // Every attempted writer commit obtains a nonblocking short root/op
        // pin. A pending guardian never waits behind a pin held by this worker.
        auto result=journal->complete_release(binding,preserved,[binding,preserved]()->std::shared_ptr<void>{
          return luma::display_guard::pin_completed_release(binding,true,preserved);
        });
        if(result.state=="cancelled"&&result.cleanup=="verified"){
          // Leave finished this row itself, so nothing else would free its start slot: every later Play would answer
          // busy until the native restarts. Release exactly this scope under the lifecycle lock, never another start's.
          const luma::start_intent::scope owner{binding.operation,binding.client,binding.session,binding.app,binding.stream};
          std::unique_lock<std::recursive_mutex> lifecycle(proc::managed_session.mutex,std::defer_lock);
          const auto lock_deadline=std::chrono::steady_clock::now()+5s;
          while(!lifecycle.try_lock()){
            if(std::chrono::steady_clock::now()>=lock_deadline){luma::display_guard::log("completed release slot unresolved code=lifecycleBusy operation="+binding.operation);return;}
            std::this_thread::sleep_for(25ms);
          }
          proc::managed_session.start_effects.release_terminal(owner);
          proc::managed_session.finish_start_operation(binding.operation);
          return;
        }
        if(result.error!="recoveryPending"){
          luma::display_guard::log("completed release unresolved code="+result.error+" operation="+binding.operation);return;
        }
        bool stopping_now=false;{std::lock_guard lock(mutex);stopping_now=stopping;}
        if(stopping_now){luma::display_guard::log("completed release unresolved code=workerStopping operation="+binding.operation);return;}
        if(std::chrono::steady_clock::now()>=deadline){luma::display_guard::log("completed release unresolved code=receiptTimeout operation="+binding.operation);return;}
        std::this_thread::sleep_for(std::chrono::milliseconds(100)); // no root/op/journal lock held
      }
#else
      (void)binding;(void)preserved;
#endif
    }
  public:
    scoped_cleanup_worker():worker([this]{for(;;){work item;{std::unique_lock lock(mutex);wake.wait(lock,[&]{return stopping||!queue.empty();});if(stopping&&queue.empty())return;item=std::move(queue.front());queue.pop_front();}if(item.completion)drain_completed(*item.completion,item.preserved);else drain(item.owner);{std::lock_guard lock(mutex);pending.finish(item.owner);completed_bindings.erase({item.owner.client,item.owner.operation});}}}){}
    ~scoped_cleanup_worker(){{std::lock_guard lock(mutex);stopping=true;}wake.notify_one();worker.join();}
    bool enqueue(const luma::start_intent::scope& owner){
      if(owner.empty())return false;std::lock_guard lock(mutex);if(stopping)return false;
      const auto result=pending.enqueue(owner);
      if(result==luma::start_intent::cleanup_exclusion::enqueue_result::already_pending)return true;
      if(result!=luma::start_intent::cleanup_exclusion::enqueue_result::queued)return false;
      queue.push_back({owner,{}});wake.notify_one();return true;
    }
    bool enqueue_completed(const luma::start_intent::journal::release_binding&binding,bool preserved){
      if(!luma::start_intent::journal::valid_release_binding(binding))return false;
      const luma::start_intent::scope owner{binding.operation,binding.client,binding.session,binding.app,binding.stream};
      std::lock_guard lock(mutex);if(stopping)return false;
      const auto result=pending.enqueue(owner);
      if(result==luma::start_intent::cleanup_exclusion::enqueue_result::already_pending){
        auto prior=completed_bindings.find({owner.client,owner.operation});
        return prior!=completed_bindings.end()&&luma::start_intent::journal::same_release_identity(prior->second,binding);
      }
      if(result!=luma::start_intent::cleanup_exclusion::enqueue_result::queued)return false;
      completed_bindings.emplace(std::make_pair(owner.client,owner.operation),binding);
      queue.push_back({owner,binding,preserved});wake.notify_one();return true;
    }
    // Called before lifecycle reservation; no lifecycle/disk/network work is
    // performed while this worker mutex is held.
    bool hold_existing_cleanup(const luma::start_intent::scope& old,const luma::start_intent::scope& next){
      std::lock_guard lock(mutex);return !stopping&&pending.try_hold(old,next);
    }
    bool release_existing_cleanup(const luma::start_intent::scope& old,const luma::start_intent::scope& next){
      std::lock_guard lock(mutex);return pending.release(old,next);
    }
  };
  std::atomic<std::shared_ptr<scoped_cleanup_worker>> start_cleanup;
#if defined(_WIN32)
  luma::start_intent::journal::release_capture capture_completed_start_release(const std::string&client,const std::string&session,const std::string&app,const std::string&stream,const std::string&lease){
    DWORD own_session=0;if(!ProcessIdToSessionId(GetCurrentProcessId(),&own_session)||!luma::display_guard::support_root_and_session(own_session))return {true,{}};
    auto journal=managed_start_journal();return journal?journal->capture_release(client,session,app,stream,lease):luma::start_intent::journal::release_capture{};
  }
  bool queue_completed_start_release(const luma::start_intent::journal::release_binding&binding,bool preserved){
    auto cleanup=start_cleanup.load();return cleanup&&cleanup->enqueue_completed(binding,preserved);
  }
#endif
  void queue_start_cleanup(const std::string& client,const std::string& operation) {
    auto journal=managed_start_journal();auto cleanup=start_cleanup.load();if(!journal||!cleanup)return;
    const auto state=journal->query(client,operation);const auto stream=journal->stream_for(client,operation);
    if(!state.cancellation_requested||state.state=="cancelled"||state.session.empty()||!stream)return;
    (void)cleanup->enqueue({operation,client,state.session,state.app,*stream});
  }
  // A writer can finish after the bounded HTTP wait. Reconcile only a fully
  // committed exact handoff; an ambiguous disk failure keeps both fences.
  void reconcile_existing_transfer(const std::string& client,const std::string& operation) {
    auto journal=managed_start_journal();auto cleanup=start_cleanup.load();if(!journal||!cleanup)return;
    std::optional<std::pair<luma::start_intent::scope,luma::start_intent::scope>> pending;
    {std::lock_guard lock(proc::managed_session.mutex);pending=proc::managed_session.start_effects.pending_existing_transfer(client,operation);}
    if(!pending)return;const auto &old=pending->first;const auto &next=pending->second;
    const auto before=journal->query(client,old.operation);const auto after=journal->query(client,operation);
    const auto intent=journal->intent(client,operation);
    if(!intent||intent->kind!="existing"||before.boot!=after.boot||before.state!="cancelled"||
       before.cleanup!="verified"||!before.game_preserved||before.session!=old.session||before.app!=old.app||
       (after.state!="accepted"&&after.state!="cancelling"&&after.state!="cancelled"))return;
    bool committed=false;
    {std::lock_guard lock(proc::managed_session.mutex);
      committed=proc::managed_session.start_effects.commit_existing_transfer(old,next);
      if(committed&&after.state=="cancelled"&&after.cleanup=="none"&&after.cancellation_requested&&
         proc::managed_session.start_effects.withdraw_existing_before_claim(client,operation))
        proc::managed_session.finish_start_operation(operation);
    }
    if(committed&&cleanup->release_existing_cleanup(old,next))queue_start_cleanup(old.client,old.operation);
  }
  // One scheduled sweep at a time. Disk/CAS runs on the bounded journal writer;
  // no lifecycle/RTSP/display lock is held, and cleanup has its own worker.
  void schedule_start_expiry(std::weak_ptr<luma::start_intent::journal> weak,
      std::shared_ptr<luma::start_intent::expiry_sweep> sweep=std::make_shared<luma::start_intent::expiry_sweep>()) {
    task_pool.pushDelayed([weak,sweep]{
      auto journal=weak.lock();if(!journal||managed_start_journal()!=journal)return;
      for(const auto& intent:sweep->tick(*journal)){
        queue_start_cleanup(intent.client,intent.operation);
      }
      schedule_start_expiry(weak,sweep);
    },250ms);
  }
  bool mark_start_streaming(const luma::start_intent::scope& owner){
    if(owner.empty())return true;auto journal=managed_start_journal();if(!journal)return false;
    auto state=journal->query(owner.client,owner.operation);
    auto result=journal->transition(owner.client,owner.operation,state.result_revision,"streaming",state.lease);
    if(result.outcome=="accepted"&&managed_start_allowed(owner)){
      // Streaming is the end of the start: release its lock so leave and the next start are not "busy".
      proc::managed_session.finish_start_operation(owner.operation);
      return true;
    }
    auto intent=journal->intent(owner.client,owner.operation);if(intent)(void)journal->cancel(owner.client,owner.operation,intent->expected);
    queue_start_cleanup(owner.client,owner.operation);return false;
  }
  nlohmann::json start_state_json(const luma::start_intent::result& r) {
    return {{"schemaVersion",1},{"bootID",r.boot},{"operationID",r.operation},
      {"startRevision",r.start_revision},{"operationRevision",r.operation_revision},{"resultRevision",r.result_revision},
      {"requestOutcome",r.outcome},{"state",r.state},{"cancellationRequested",r.cancellation_requested},
      {"cleanupOutcome",r.cleanup},{"gamePreserved",r.game_preserved},{"sessionID",luma::start_intent::lower_uuid(r.session)},
      {"appUUID",luma::start_intent::lower_uuid(r.app)},{"displayLeaseID",r.lease},{"errorCode",r.error}};
  }
#if defined(_WIN32)
  // Existing-only admission is private to the pinned local Host. No client
  // supplies a PID, path, lifetime handle, or relationship authority.
  nlohmann::json managed_existing_start(const nlohmann::json& data,std::shared_ptr<luma::lifecycle::existing_host_proof> host) {
    const auto failure=[](const char*code){return nlohmann::json{{"errorCode",code}};};
    auto journal=managed_start_journal();auto cleanup=start_cleanup.load();
    if(!journal||!cleanup||luma::trust_recovery::admission_blocked())return failure("nativeUnavailable");
    if(!luma::driver_gate::available())return failure("driverBusy");
    const auto fingerprint=data.at("engineCertificateFingerprint").get<std::string>();
    const auto client=managed_start_owner(fingerprint,true);if(!client)return failure("unauthorized");
    const auto game=data.at("gameUUID").get<std::string>();const auto op=data.at("operationID").get<std::string>();
    const auto mode=data.at("evidenceMode").get<std::string>();
    auto view=luma::lifecycle::refresh();
    auto proof=luma::lifecycle::pin_observed_target(view,data.at("bootID").get<std::string>(),
      data.at("observationEpoch").get<std::string>(),data.at("expectedRevision").get<std::uint64_t>(),game,std::move(host));
    if(!proof)return failure("identityUnavailable");
    std::error_code ec;auto lease=fs::symlink_status(luma::display_guard::file(),ec);
    if(lease.type()!=fs::file_type::not_found||(ec&&ec!=std::errc::no_such_file_or_directory))return failure("displayRestorePending");
    const auto app_id=data.at("appID").get<std::string>();
    const auto session=uuid_util::uuid_t::generate().string();
    luma::start_intent::scope old{},next{op,*client,session,{},"1"};
    std::optional<luma::start_intent::journal::existing_handoff> old_proof;
    for(const auto &candidate:journal->handoff_candidates()) {
      if(candidate.client!=*client||luma::start_intent::lower_uuid(candidate.app)!=game||
         (mode=="closeBound"&&luma::start_intent::lower_uuid(candidate.session)!=data.at("sessionID").get<std::string>()))continue;
      if(old_proof)return failure("busy");
      old={candidate.operation,candidate.client,candidate.session,candidate.app,candidate.stream};
      auto state=journal->query(candidate.client,candidate.operation);
      old_proof=luma::start_intent::journal::existing_handoff{state.boot,candidate.client,candidate.operation,
        candidate.session,candidate.app,candidate.stream,state.result_revision};
    }
    if(old_proof)next.app=old.app;
    bool held=false,reserved=false,transferred=false;
    std::string prior_start;decltype(proc::managed_session.start_operation_since) prior_start_since{};
    if(old_proof) { held=cleanup->hold_existing_cleanup(old,next);if(!held)return failure("busy"); }
    auto resume_cleanup=[&]{if(held&&cleanup->release_existing_cleanup(old,next))queue_start_cleanup(old.client,old.operation);held=false;};
    const bool admitted=luma::lifecycle::service().with_idle_close_worker([&](const auto &records){
      std::lock_guard lock(proc::managed_session.mutex);const auto current=proc::managed_session.snapshot();
      if(proc::managed_session.closing||proc::managed_session.preparing_display||proc::managed_session.close_recovery_pending||
         !current.session.empty()||!current.app.empty()||!current.owner.empty()||!rtsp_stream::existing_start_quiescent()||
         !luma::display_guard::active_token.empty()||!luma::display_guard::active_owner.empty())return false;
      const auto &apps=proc::proc.get_apps();auto app=std::find_if(apps.begin(),apps.end(),[&](const auto &item){
        return item.id==app_id&&luma::start_intent::lower_uuid(item.uuid)==game;});
      if(app==apps.end()||app_id==std::to_string(proc::input_only_app_id)||app_id==std::to_string(proc::terminate_app_id))return false;
      if(next.app.empty())next.app=app->uuid;
      if(luma::start_intent::lower_uuid(next.app)!=game)return false;
      if(mode=="closeBound") {
        const auto it=records.find(*client+data.at("closeOperationID").get<std::string>());
        if(it==records.end())return false;const auto &close=*it->second;
        const auto state=close.value.value("state",std::string{});
        if(close.owner!=*client||luma::start_intent::lower_uuid(close.session)!=data.at("sessionID").get<std::string>()||
           luma::start_intent::lower_uuid(close.target)!=game||close.generation!=proc::managed_session.relationship_generation||
           (state!="needsForce"&&state!="failed")||!close.value.value("streamStopped",false)||!close.restored.load()||
           close.processes.size()!=1||close.pinned.size()!=1||!close.pinned[0]||
           close.processes[0].pid!=proof->identity.pid||close.processes[0].created!=proof->identity.created||
           !luma::game_process::same_path(close.processes[0].executable,proof->identity.executable))return false;
      }
      const bool pending=proc::managed_session.start_pending();
      if(pending&&(!old_proof||proc::managed_session.start_operation!=old.operation))return false;
      if(old_proof)transferred=proc::managed_session.start_effects.begin_existing_transfer(old,next);
      else reserved=proc::managed_session.start_effects.reserve(next,true);
      if(!transferred&&!reserved)return false;
      if(!proc::managed_session.start_effects.attach_existing_proof(next,proof)) {
        if(transferred)proc::managed_session.start_effects.rollback_existing_transfer(old,next);
        else proc::managed_session.start_effects.release_terminal(next);
        transferred=reserved=false;return false;
      }
      prior_start=proc::managed_session.start_operation;prior_start_since=proc::managed_session.start_operation_since;
      proc::managed_session.begin_start_operation(op);return true;
    });
    if(!admitted){resume_cleanup();return failure("busy");}
    luma::start_intent::request q{*client,op,data.at("expectedStartRevision").get<std::int32_t>(),"existing",app_id,
      mode=="closeBound"?data.at("sessionID").get<std::string>():std::string{},game};
    q.stream_options=data.at("normalizedOptions").get<std::string>();q.evidence_mode=mode;
    q.observation_boot=data.at("bootID").get<std::string>();q.observation_epoch=data.at("observationEpoch").get<std::string>();
    q.observation_revision=data.at("expectedRevision").get<std::uint64_t>();
    if(mode=="closeBound")q.close_operation=data.at("closeOperationID").get<std::string>();
    auto result=old_proof?journal->handoff_existing(std::move(q),*old_proof):journal->begin(std::move(q));
    const bool uncertain=result.error=="unknown"||result.error=="ioFailure"||result.outcome=="unknown";
    if(!uncertain) {
      std::lock_guard lock(proc::managed_session.mutex);
      if(result.outcome=="accepted"||result.outcome=="noChange") {
        if(transferred)proc::managed_session.start_effects.commit_existing_transfer(old,next);
        if(result.state=="cancelled"&&result.cleanup=="none"&&proc::managed_session.start_effects.withdraw_existing_before_claim(*client,op))
          proc::managed_session.finish_start_operation(op);
      } else {
        if(transferred)proc::managed_session.start_effects.rollback_existing_transfer(old,next);
        else proc::managed_session.start_effects.release_terminal(next);
        if(proc::managed_session.start_operation==op){
          proc::managed_session.start_operation=prior_start;proc::managed_session.start_operation_since=prior_start_since;
        }
      }
    }
    if(!uncertain)resume_cleanup();
    if(managed_start_owner(fingerprint,true)!=client||!proof->valid()) {
      const auto cancelled=journal->cancel(*client,op,data.at("expectedStartRevision").get<std::int32_t>());
      if(cancelled.state=="cancelled"&&cancelled.cleanup=="none"&&cancelled.cancellation_requested){
        std::lock_guard lock(proc::managed_session.mutex);
        if(proc::managed_session.start_effects.withdraw_existing_before_claim(*client,op))proc::managed_session.finish_start_operation(op);
      }
      queue_start_cleanup(*client,op);return failure("identityChanged");
    }
    return start_state_json(result);
  }
#endif
  nlohmann::json managed_start_action(const nlohmann::json& data,const std::string& action) {
    const auto failure=[](const char* code){return nlohmann::json{{"errorCode",code}};};
    auto journal=managed_start_journal();if(!journal)return failure("nativeUnavailable");
    const auto fingerprint=data.at("engineCertificateFingerprint").get<std::string>();
    const bool play=action=="begin"&&data.at("kind")=="play";
    if(action=="begin"&&luma::trust_recovery::admission_blocked())return failure("nativeUnavailable");
    auto client=managed_start_owner(fingerprint,play);if(!client)return failure("unauthorized");
    const auto operation=data.at("operationID").get<std::string>();
    if(!luma::start_intent::canonical_uuid(operation))return failure("invalid");
    luma::start_intent::result result;
    if(action=="begin"&&!luma::driver_gate::available())return failure("driverBusy");
    if(action=="state")result=journal->query(*client,operation);
    else if(action=="cancel")result=journal->cancel(*client,operation,data.at("expectedStartRevision").get<std::int32_t>());
    else {
      luma::start_intent::request q{*client,operation,data.at("expectedStartRevision").get<std::int32_t>(),
        data.at("kind").get<std::string>(),data.at("appID").get<std::string>(),
        data.at("expectedSessionID").get<std::string>(),data.at("expectedAppUUID").get<std::string>()};
      q.stream_options=data.value("normalizedOptions",std::string{});
      const auto& apps=proc::proc.get_apps();
      const auto app=std::find_if(apps.begin(),apps.end(),[&](const auto& app){return app.id==q.app_id;});
      if(app==apps.end()||q.app_id==std::to_string(proc::input_only_app_id)||q.app_id==std::to_string(proc::terminate_app_id))return failure("invalid");
      if(q.kind=="resume") {
        q.expected_session=luma::start_intent::lower_uuid(q.expected_session);
        q.expected_app=luma::start_intent::lower_uuid(q.expected_app);
        std::lock_guard lock(proc::managed_session.mutex);auto current=proc::managed_session.snapshot();
        if(current.owner!=*client||luma::start_intent::lower_uuid(current.session)!=q.expected_session||luma::start_intent::lower_uuid(current.app)!=q.expected_app||current.app!=app->uuid)return failure("unauthorized");
      }
      // A cleanup left 'blocked' for a session that no longer exists (a Host restart blocks every in-flight start)
      // would otherwise make every later Begin answer busy until the journal file is removed by hand.
      {
        std::string live_session;
        {std::lock_guard lock(proc::managed_session.mutex);live_session=proc::managed_session.snapshot().session;}
        const bool game_running=!proc::proc.get_running_app_uuid().empty();
        const bool streaming_now=rtsp_stream::active_or_draining();
        for(const auto& stale:journal->settleable_starts()){
          // A blocked cleanup of a session that no longer exists, or a start whose stream already ended: nothing is
          // in flight for it, yet it would make every Begin (including Continue) answer busy.
          if(!(stale.blocked?(stale.session!=live_session||(!streaming_now&&!game_running)):!streaming_now))continue;
          if(!stale.blocked){const auto intent=journal->intent(stale.client,stale.operation);if(!intent)continue;(void)journal->cancel(stale.client,stale.operation,intent->expected);}
          if(journal->finish(stale.client,stale.operation,true,game_running,"none").cleanup=="verified"){
            std::lock_guard lock(proc::managed_session.mutex);
            if(stale.session==live_session&&!streaming_now&&!game_running){
              proc::managed_session.cleared();
            }
            proc::managed_session.start_effects.release_terminal({stale.operation,stale.client,stale.session,stale.app,stale.stream});
            proc::managed_session.finish_start_operation(stale.operation);
          }
        }
      }
      // No lifecycle/guardian lock survives across the durable writer.
      result=journal->begin(std::move(q));
    }
    if(managed_start_owner(fingerprint,play)!=client)return failure("unauthorized");
    if(action=="state"||action=="cancel")reconcile_existing_transfer(*client,operation);
    if(action=="cancel"&&result.state=="cancelled"&&result.cancellation_requested&&result.cleanup=="none") {
      // A pre-claim cancel has no journal scope to enqueue. The durable
      // cancelled/none receipt excludes later claim; release only its exact
      // never-entered existing reservation, never an ordinary Play slot.
      std::lock_guard lifecycle(proc::managed_session.mutex);
      if(proc::managed_session.start_effects.withdraw_existing_before_claim(*client,operation)&&
         proc::managed_session.start_operation==operation)proc::managed_session.start_operation.clear();
    }
    if(action=="cancel"&&result.cancellation_requested)queue_start_cleanup(*client,operation);
    return start_state_json(result);
  }
#endif

  nlohmann::json get_all_clients() {
#ifdef LUMA_MANAGED_UI
    std::lock_guard native_client_lock(managed_pairing_mutex);
    try {
      luma::trust_recovery::checkpoint_empty(luma::trust_recovery::utf8_path(config::nvhttp.file_state),
        luma::trust_recovery::module_path(),client_root.named_devices.empty(),[]{save_state();});
    } catch(const std::exception& failure) {BOOST_LOG(error)<<"Native empty trust checkpoint remains pending: "<<failure.what();}

#endif
    nlohmann::json named_cert_nodes = nlohmann::json::array();
    client_t &client = client_root;
    std::list<std::string> connected_uuids = rtsp_stream::get_all_session_uuids();

    for (auto &named_cert : client.named_devices) {
      nlohmann::json named_cert_node;
      named_cert_node["name"] = named_cert->name;
      named_cert_node["uuid"] = named_cert->uuid;
#ifdef LUMA_MANAGED_UI
      named_cert_node["certificate_sha256"] = managed_certificate_fingerprint(named_cert->cert);
#endif
      named_cert_node["display_mode"] = named_cert->display_mode;
      named_cert_node["perm"] = static_cast<uint32_t>(named_cert->perm);
      named_cert_node["enable_legacy_ordering"] = named_cert->enable_legacy_ordering;
      named_cert_node["allow_client_commands"] = named_cert->allow_client_commands;
      named_cert_node["always_use_virtual_display"] = named_cert->always_use_virtual_display;

      // Add "do" commands if available
      if (!named_cert->do_cmds.empty()) {
        nlohmann::json do_cmds_node = nlohmann::json::array();
        for (const auto &cmd : named_cert->do_cmds) {
          do_cmds_node.push_back(crypto::command_entry_t::serialize(cmd));
        }
        named_cert_node["do"] = do_cmds_node;
      }

      // Add "undo" commands if available
      if (!named_cert->undo_cmds.empty()) {
        nlohmann::json undo_cmds_node = nlohmann::json::array();
        for (const auto &cmd : named_cert->undo_cmds) {
          undo_cmds_node.push_back(crypto::command_entry_t::serialize(cmd));
        }
        named_cert_node["undo"] = undo_cmds_node;
      }

      // Determine connection status
      bool connected = false;
      if (connected_uuids.empty()) {
        connected = false;
      } else {
        for (auto it = connected_uuids.begin(); it != connected_uuids.end(); ++it) {
          if (*it == named_cert->uuid) {
            connected = true;
            connected_uuids.erase(it);
            break;
          }
        }
      }
      named_cert_node["connected"] = connected;

      named_cert_nodes.push_back(named_cert_node);
    }

    return named_cert_nodes;
  }

  void applist(resp_https_t response, req_https_t request) {
    print_req<SunshineHTTPS>(request);

    pt::ptree tree;

    auto g = util::fail_guard([&]() {
      std::ostringstream data;

      pt::write_xml(data, tree);
      response->write(data.str());
      response->close_connection_after_response = true;
    });

    auto &apps = tree.add_child("root", pt::ptree {});

    apps.put("<xmlattr>.status_code", 200);

    auto named_cert_p = get_verified_cert(request);
    if (!!(named_cert_p->perm & PERM::_all_actions)) {
      auto current_appid = proc::proc.running();
      auto should_hide_inactive_apps = config::input.enable_input_only_mode && current_appid > 0 && current_appid != proc::input_only_app_id;

      auto app_list = proc::proc.get_apps();

      bool enable_legacy_ordering = config::sunshine.legacy_ordering && named_cert_p->enable_legacy_ordering;
      size_t bits;
      if (enable_legacy_ordering) {
        bits = zwpad::pad_width_for_count(app_list.size());
      }

      for (size_t i = 0; i < app_list.size(); i++) {
        auto& app = app_list[i];
        auto appid = util::from_view(app.id);
        if (should_hide_inactive_apps) {
          if (
            appid != current_appid
            && appid != proc::input_only_app_id
            && appid != proc::terminate_app_id
          ) {
            continue;
          }
        } else {
          if (appid == proc::terminate_app_id) {
            continue;
          }
        }

        std::string app_name;
        if (enable_legacy_ordering) {
          app_name = zwpad::pad_for_ordering(app.name, bits, i);
        } else {
          app_name = app.name;
        }

        pt::ptree app_node;

        app_node.put("IsHdrSupported"s, video::active_hevc_mode == 3 ? 1 : 0);
        app_node.put("AppTitle"s, app_name);
        app_node.put("UUID", app.uuid);
        app_node.put("IDX", app.idx);
        app_node.put("ID", app.id);

        apps.push_back(std::make_pair("App", std::move(app_node)));
      }
    } else {
      BOOST_LOG(debug) << "Permission ListApp denied for [" << named_cert_p->name << "] (" << (uint32_t)named_cert_p->perm << ")";

      pt::ptree app_node;

      app_node.put("IsHdrSupported"s, 0);
      app_node.put("AppTitle"s, "Permission Denied");
      app_node.put("UUID", "");
      app_node.put("IDX", "0");
      app_node.put("ID", "114514");

      apps.push_back(std::make_pair("App", std::move(app_node)));

      return;
    }

  }

#ifdef LUMA_MANAGED_UI
  bool claim_start(const args_t& args,const crypto::named_cert_t* cert,const std::string& kind,
      const std::string& app_id,const std::string& app_uuid,
      std::shared_ptr<rtsp_stream::launch_session_t> launch,std::string& error) {
    auto journal=managed_start_journal();
    if(!journal){error="nativeUnavailable";return false;}
    // Name the branch that refused, so a "busy" in the field points at one cause instead of five.
    const auto busy=[&](const char*branch,const std::string&holder){
      BOOST_LOG(warning)<<"Luma start claim refused as busy: "<<branch<<(holder.empty()?std::string{}:" held by operation "+holder)<<" client="<<cert->uuid;
      error="busy";return false;
    };
    if(!journal->required(cert->uuid)){if(journal->has_active())return busy("legacyStartActive","");return true;} // untouched idle legacy client
    const auto op=luma::start_intent::query_operation(get_arg(args,"uuid",""),args.count("uuid"));
    if(op.empty()){error="unsupported";return false;}
    auto intent=journal->intent(cert->uuid,op);auto prior=journal->query(cert->uuid,op);
    const bool existing=intent&&intent->kind=="existing";
    if(existing&&kind!="play"){error="unsupported";return false;}
    if(!intent||(!existing&&intent->kind!=kind&&!(kind=="resume"&&intent->kind=="play"))||intent->app_id!=app_id||prior.state!="accepted"||prior.cancellation_requested){error="operationChanged";return false;}
    std::unique_lock lifecycle(proc::managed_session.mutex);
    auto current=proc::managed_session.snapshot();
    // Safety net: a slot whose own journal row already finished (a Leave that finished the row but could not free the
    // slot) can never be entered again. Free it here rather than refuse every later Play until the native restarts.
    if(const auto held=proc::managed_session.start_effects.held();held&&held->operation!=op){
      const auto row=journal->query(held->client,held->operation);
      if(row.state=="cancelled"&&(row.cleanup=="verified"||row.cleanup=="none")){
        BOOST_LOG(warning)<<"Luma start claim freed a finished start slot operation="<<held->operation<<" state="<<row.state<<"/"<<row.cleanup;
        proc::managed_session.start_effects.release_terminal(*held);
        proc::managed_session.finish_start_operation(held->operation);
      }
    }
    const bool start_pending=proc::managed_session.start_pending();
    if(proc::managed_session.closing)return busy("closing","");
    if(proc::managed_session.preparing_display)return busy("preparingDisplay","");
    if(proc::managed_session.close_recovery_pending)return busy("closeRecoveryPending","");
    if(start_pending&&(!existing||proc::managed_session.start_operation!=op))return busy("startOperationPending",proc::managed_session.start_operation);
    if(existing&&!current.session.empty()){error="sessionChanged";return false;}
    if(!current.session.empty()&&(current.owner!=cert->uuid||current.app!=app_uuid)){error="sessionChanged";return false;}
    if(intent->kind=="resume"&&(luma::start_intent::lower_uuid(current.session)!=intent->expected_session||luma::start_intent::lower_uuid(current.app)!=intent->expected_app)){error="sessionChanged";return false;}
    std::string session;
    if(existing){
      auto reserved=proc::managed_session.start_effects.existing_scope(cert->uuid,op,app_uuid);
      if(!reserved||proc::managed_session.start_operation!=op||luma::start_intent::lower_uuid(app_uuid)!=intent->expected_app){error="sessionChanged";return false;}
      const auto proof=proc::managed_session.start_effects.existing_proof(*reserved);
      if(!proof||!proof->valid()){error="identityUnavailable";return false;}
      session=reserved->session;
      launch->start_scope={op,cert->uuid,session,app_uuid,std::to_string(launch->id)};
      if(!proc::managed_session.start_effects.rebind_existing_stream(*reserved,launch->start_scope)){error="sessionChanged";return false;}
      launch->existing_only=true;launch->client_do_cmds.clear();launch->client_undo_cmds.clear();
    }else{
      session=current.session.empty()?uuid_util::uuid_t::generate().string():current.session;
      launch->start_scope={op,cert->uuid,session,app_uuid,std::to_string(launch->id)};
      if(!proc::managed_session.start_effects.reserve(launch->start_scope)){
        const auto held=proc::managed_session.start_effects.held();
        return busy("effectSlotHeld",held?held->operation:std::string{});
      }
      proc::managed_session.begin_start_operation(op);
    }
    launch->stream_options=intent->stream_options;
    lifecycle.unlock();
    // Persist immutable session/app/client/stream before any display or command.
    const auto claimed=journal->claim(cert->uuid,op,prior.result_revision,session,app_uuid,std::to_string(launch->id));
    lifecycle.lock();auto now=proc::managed_session.snapshot();
    if(claimed.outcome!="accepted"||proc::managed_session.start_operation!=op||
       now.session!=current.session||now.app!=current.app||now.owner!=current.owner||!managed_start_allowed(launch->start_scope)){
      // Keep the withdrawn reservation until durable terminality. Clearing its
      // string alone would allow a delayed effect worker to enter afterwards.
      const bool no_effects=proc::managed_session.start_effects.withdraw_before_effects(launch->start_scope);
      const auto existing_proof=existing?proc::managed_session.start_effects.existing_proof(launch->start_scope):nullptr;
      const bool preserved_before_effects=existing ? bool(existing_proof&&existing_proof->valid()) : !proc::proc.get_running_app_uuid().empty();
      lifecycle.unlock();
      const auto cancelled=journal->cancel(cert->uuid,op,intent->expected);
      if(no_effects){
        const auto done=cancelled.state=="cancelled"&&cancelled.cleanup=="none"?cancelled:
          journal->finish_no_effects(cert->uuid,op,session,app_uuid,std::to_string(launch->id),preserved_before_effects);
        if(done.state=="cancelled"&&done.cleanup=="none"){
          lifecycle.lock();proc::managed_session.start_effects.release_terminal(launch->start_scope);
          if(proc::managed_session.start_operation==op)proc::managed_session.start_operation.clear();lifecycle.unlock();
        }
      }
      queue_start_cleanup(cert->uuid,op);
      error=claimed.error=="none"?"cancelled":claimed.error;return false;
    }
    return true;
  }
  void release_start_reservation(const luma::start_intent::scope& scope) {
    if(scope.empty())return;auto journal=managed_start_journal();if(!journal)return;
    bool no_effects=false,preserved_before_effects=false;
    {std::lock_guard lock(proc::managed_session.mutex);
      const auto state=journal->query(scope.client,scope.operation);
      if(state.state=="executing"||state.cancellation_requested)
        no_effects=proc::managed_session.start_effects.withdraw_before_effects(scope);
      preserved_before_effects=!proc::proc.get_running_app_uuid().empty();
    }
    if(no_effects){
      auto intent=journal->intent(scope.client,scope.operation);
      if(intent)(void)journal->cancel(scope.client,scope.operation,intent->expected);
      const auto done=journal->finish_no_effects(scope.client,scope.operation,scope.session,scope.app,scope.stream,preserved_before_effects);
      if(done.state=="cancelled"&&done.cleanup=="none"){
        std::lock_guard lock(proc::managed_session.mutex);proc::managed_session.start_effects.release_terminal(scope);
        if(proc::managed_session.start_operation==scope.operation)proc::managed_session.start_operation.clear();
      }
    }
    queue_start_cleanup(scope.client,scope.operation);
  }
  bool publish_start(std::shared_ptr<rtsp_stream::launch_session_t> launch,std::string& error) {
    if(launch->start_scope.empty()){if(managed_start_allowed(launch->start_scope,launch->unique_id))return true;error="unsupported";return false;}
    auto journal=managed_start_journal();if(!journal){error="nativeUnavailable";return false;}
    const auto owner=launch->start_scope;
    std::string token;
    {std::lock_guard lock(proc::managed_session.mutex);
      if(!managed_start_allowed(owner)||proc::managed_session.start_operation!=owner.operation){error="cancelled";return false;}
      if(!proc::managed_session.start_effects.enter(owner)){error="cancelled";return false;}
      token=luma::display_guard::lease_id_for(owner.session,owner.app,owner.client);
    }
    const auto before=journal->query(owner.client,owner.operation);
    const auto next=journal->transition(owner.client,owner.operation,before.result_revision,"awaitingStream",token);
    if(next.outcome!="accepted"||!managed_start_allowed(owner)){error=next.error=="none"?"cancelled":next.error;return false;}
    return true;
  }
#endif

  void launch(bool &host_audio, resp_https_t response, req_https_t request) {
#ifdef LUMA_MANAGED_UI
    if(!luma::driver_gate::available()){boost::property_tree::ptree unavailable;unavailable.put("root.<xmlattr>.status_code",503);unavailable.put("root.<xmlattr>.luma_error_code","driverBusy");std::ostringstream bytes;boost::property_tree::write_xml(bytes,unavailable);response->write(bytes.str());response->close_connection_after_response=true;return;}
#endif
    print_req<SunshineHTTPS>(request);

    pt::ptree tree;
    auto g = util::fail_guard([&]() {
      std::ostringstream data;

      pt::write_xml(data, tree);
      response->write(data.str());
      response->close_connection_after_response = true;
    });

#ifdef LUMA_MANAGED_UI
    if(luma::trust_recovery::admission_blocked()) {
      tree.put("root.<xmlattr>.status_code",503);
      tree.put("root.<xmlattr>.status_message","Host approval recovery is pending");
      return;
    }
#endif

    auto args = request->parse_query_string();

    auto appid_str = get_arg(args, "appid", "0");
    auto appuuid_str = get_arg(args, "appuuid", "");
    auto appid = util::from_view(appid_str);
    bool is_input_only = config::input.enable_input_only_mode && (appid == proc::input_only_app_id || (appuuid_str == REMOTE_INPUT_UUID));
    auto named_cert_p = get_verified_cert(request);
#ifdef LUMA_MANAGED_UI
    // Admission must precede running(): the latter can reap a process and run
    // undo commands. A scoped existing-only request never invokes that path.
    auto starts=managed_start_journal();
    if(!starts){tree.put("root.<xmlattr>.status_code",503);tree.put("root.<xmlattr>.luma_error_code","nativeUnavailable");return;}
    const auto preflight=luma::start_intent::launch_preflight(*starts,named_cert_p->uuid,get_arg(args,"uuid",""),args.count("uuid"),appid_str,appuuid_str,
      is_input_only||appid==proc::terminate_app_id||appuuid_str==TERMINATE_APP_UUID);
    if(preflight.mode==luma::start_intent::launch_mode::rejected){tree.put("root.<xmlattr>.status_code",409);tree.put("root.<xmlattr>.luma_error_code",preflight.error);return;}
    const bool existing_request=preflight.mode==luma::start_intent::launch_mode::existing;
#else
    const bool existing_request=false;
#endif
    auto current_appid = existing_request ? 0 : proc::proc.running();
    auto current_app_uuid = existing_request ? std::string{} : proc::proc.get_running_app_uuid();
    auto perm = PERM::launch;

    BOOST_LOG(verbose) << "Launching app [" << appid_str << "] with UUID [" << appuuid_str << "]";
    // BOOST_LOG(verbose) << "QS: " << request->query_string;

    // If we have already launched an app, we should allow clients with view permission to join the input only or current app's session.
    if (
      !existing_request && current_appid > 0
      && (appuuid_str != TERMINATE_APP_UUID || appid != proc::terminate_app_id)
      && (is_input_only || appid == current_appid || (!appuuid_str.empty() && appuuid_str == current_app_uuid))
    ) {
      perm = PERM::_allow_view;
    }

    if (!(named_cert_p->perm & perm)) {
      BOOST_LOG(debug) << "Permission LaunchApp denied for [" << named_cert_p->name << "] (" << (uint32_t)named_cert_p->perm << ")";

      tree.put("root.resume", 0);
      tree.put("root.<xmlattr>.status_code", 403);
      tree.put("root.<xmlattr>.status_message", "Permission denied");

      return;
    }
    if (
      args.find("rikey"s) == std::end(args) ||
      args.find("rikeyid"s) == std::end(args) ||
      args.find("localAudioPlayMode"s) == std::end(args) ||
      (args.find("appid"s) == std::end(args) && args.find("appuuid"s) == std::end(args))
    ) {
      tree.put("root.resume", 0);
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", "Missing a required launch parameter");

      return;
    }

    if (!is_input_only) {
      // Special handling for the "terminate" app
      if (
        (config::input.enable_input_only_mode && appid == proc::terminate_app_id)
        || appuuid_str == TERMINATE_APP_UUID
      ) {
        proc::proc.terminate();

        tree.put("root.resume", 0);
        tree.put("root.<xmlattr>.status_code", 410);
        tree.put("root.<xmlattr>.status_message", "App terminated.");

        return;
      }

      if (
        current_appid > 0
        && current_appid != proc::input_only_app_id
        && (
          (appid > 0 && appid != current_appid)
          || (!appuuid_str.empty() && appuuid_str != current_app_uuid)
        )
      ) {
        tree.put("root.resume", 0);
        tree.put("root.<xmlattr>.status_code", 400);
        tree.put("root.<xmlattr>.status_message", "An app is already running on this host");

        return;
      }
    }

    host_audio = util::from_view(get_arg(args, "localAudioPlayMode"));
    auto launch_session = make_launch_session(host_audio, is_input_only, args, named_cert_p);
#ifdef LUMA_MANAGED_UI
    std::string start_error;
    const auto& start_apps=proc::proc.get_apps();
    const auto start_app=std::find_if(start_apps.begin(),start_apps.end(),[&](const auto& app){return app.id==appid_str;});
    if(starts&&starts->required(named_cert_p->uuid)&&(start_app==start_apps.end()||is_input_only)){
      tree.put("root.<xmlattr>.status_code",409);tree.put("root.<xmlattr>.luma_error_code","unsupported");return;
    }
    if(start_app!=start_apps.end()&&!claim_start(args,named_cert_p,"play",appid_str,start_app->uuid,launch_session,start_error)){
      tree.put("root.<xmlattr>.status_code",409);tree.put("root.<xmlattr>.luma_error_code",start_error);return;
    }
    auto start_reservation=util::fail_guard([&]{release_start_reservation(launch_session->start_scope);});
#endif


    auto encryption_mode = net::encryption_mode_for_address(request->remote_endpoint().address());
    if (!launch_session->rtsp_cipher && encryption_mode == config::ENCRYPTION_MODE_MANDATORY) {
      BOOST_LOG(error) << "Rejecting client that cannot comply with mandatory encryption requirement"sv;

      tree.put("root.<xmlattr>.status_code", 403);
      tree.put("root.<xmlattr>.status_message", "Encryption is mandatory for this host but unsupported by the client");
      tree.put("root.gamesession", 0);

      return;
    }

    bool no_active_sessions = rtsp_stream::session_count() == 0;

    if (is_input_only) {
      BOOST_LOG(info) << "Launching input only session..."sv;

      launch_session->client_do_cmds.clear();
      launch_session->client_undo_cmds.clear();

      // Still probe encoders once, if input only session is launched first
      // But we're ignoring if it's successful or not
      if (no_active_sessions && !proc::proc.virtual_display) {
        video::probe_encoders();
        if (current_appid == 0) {
          proc::proc.launch_input_only();
        }
      }
    } else if (appid > 0 || !appuuid_str.empty()) {
      if (appid == current_appid || (!appuuid_str.empty() && appuuid_str == current_app_uuid)) {
        // We're basically resuming the same app

        BOOST_LOG(debug) << "Resuming app [" << proc::proc.get_last_run_app_name() << "] from launch app path...";

        if (!proc::proc.allow_client_commands || !named_cert_p->allow_client_commands) {
          launch_session->client_do_cmds.clear();
          launch_session->client_undo_cmds.clear();
        }

        if (current_appid == proc::input_only_app_id) {
          launch_session->input_only = true;
        }

#ifdef LUMA_MANAGED_UI
        if (no_active_sessions) {
          if (!proc::proc.prepare_display(launch_session, nullptr, true)) {
            tree.put("root.resume", 0);
            tree.put("root.<xmlattr>.status_code", 503);
            tree.put("root.<xmlattr>.status_message", "The streaming display could not be prepared.");
        tree.put("root.<xmlattr>.luma_error_code", luma::start_failure::request_code());
            return;
          }
#else
        if (no_active_sessions && !proc::proc.virtual_display) {
          display_device::configure_display(config::video, *launch_session);
#endif
    #ifdef LUMA_MANAGED_UI
      if(!managed_start_allowed(launch_session->start_scope,launch_session->unique_id)){tree.put("root.<xmlattr>.status_code",409);tree.put("root.<xmlattr>.luma_error_code","cancelled");return;}
#endif
      if (video::probe_encoders()) {
            tree.put("root.resume", 0);
            tree.put("root.<xmlattr>.status_code", 503);
            tree.put("root.<xmlattr>.status_message", "Failed to initialize video capture/encoding. Is a display connected and turned on?");
#ifdef LUMA_MANAGED_UI
        luma::start_failure::reject("encoderUnavailable");
        tree.put("root.<xmlattr>.luma_error_code",luma::start_failure::request_code());
#endif

            return;
          }
        }
      } else {
        const auto& apps = proc::proc.get_apps();
        auto app_iter = std::find_if(apps.begin(), apps.end(), [&appid_str, &appuuid_str, existing_request](const auto &_app) {
          if(existing_request)return _app.id == appid_str && (appuuid_str.empty() || luma::start_intent::lower_uuid(_app.uuid)==luma::start_intent::lower_uuid(appuuid_str));
          return _app.id == appid_str || _app.uuid == appuuid_str;
        });

        if (app_iter == apps.end()) {
          BOOST_LOG(error) << "Couldn't find app with ID ["sv << appid_str << "] or UUID ["sv << appuuid_str << ']';
          tree.put("root.<xmlattr>.status_code", 404);
          tree.put("root.<xmlattr>.status_message", "Cannot find requested application");
          tree.put("root.gamesession", 0);
          return;
        }

        if (!app_iter->allow_client_commands) {
          launch_session->client_do_cmds.clear();
          launch_session->client_undo_cmds.clear();
        }

        auto err = proc::proc.execute(*app_iter, launch_session);
        if (err) {
#ifdef LUMA_MANAGED_UI
          if(err==503&&luma::start_failure::request_code().empty())luma::start_failure::reject("encoderUnavailable");
          tree.put("root.<xmlattr>.luma_error_code",luma::start_failure::request_code());
#endif
          tree.put("root.<xmlattr>.status_code", err);
          tree.put(
            "root.<xmlattr>.status_message",
            err == 503
            ? "Failed to initialize video capture/encoding. Is a display connected and turned on?"
            : "Failed to start the specified application");
          tree.put("root.gamesession", 0);

          return;
        }
      }
    } else {
      tree.put("root.<xmlattr>.status_code", 403);
      tree.put("root.<xmlattr>.status_message", "How did you get here?");
      tree.put("root.gamesession", 0);
    }

    tree.put("root.<xmlattr>.status_code", 200);
    tree.put("root.sessionUrl0", launch_session->rtsp_url_scheme + net::addr_to_url_escaped_string(request->local_endpoint().address()) + ':' + std::to_string(net::map_port(rtsp_stream::RTSP_SETUP_PORT)));
    tree.put("root.gamesession", 1);

#ifdef LUMA_MANAGED_UI
    if(!publish_start(launch_session,start_error)){
      tree.put("root.<xmlattr>.status_code",409);tree.put("root.<xmlattr>.luma_error_code",start_error);tree.put("root.gamesession",0);tree.put("root.resume",0);return;
    }
#endif
    rtsp_stream::launch_session_raise(launch_session);
  }

  void resume(bool &host_audio, resp_https_t response, req_https_t request) {
    print_req<SunshineHTTPS>(request);

    pt::ptree tree;
    auto g = util::fail_guard([&]() {
      std::ostringstream data;

      pt::write_xml(data, tree);
      response->write(data.str());
      response->close_connection_after_response = true;
    });

#ifdef LUMA_MANAGED_UI
    if(luma::trust_recovery::admission_blocked()) {
      tree.put("root.<xmlattr>.status_code",503);
      tree.put("root.<xmlattr>.status_message","Host approval recovery is pending");
      return;
    }
#endif

    auto named_cert_p = get_verified_cert(request);
    if (!(named_cert_p->perm & PERM::_allow_view)) {
      BOOST_LOG(debug) << "Permission ViewApp denied for [" << named_cert_p->name << "] (" << (uint32_t)named_cert_p->perm << ")";

      tree.put("root.resume", 0);
      tree.put("root.<xmlattr>.status_code", 403);
      tree.put("root.<xmlattr>.status_message", "Permission denied");

      return;
    }

    auto args = request->parse_query_string();
#ifdef LUMA_MANAGED_UI
    auto starts=managed_start_journal();
    if(!starts){tree.put("root.<xmlattr>.status_code",503);tree.put("root.<xmlattr>.luma_error_code","nativeUnavailable");return;}
    const auto preflight=luma::start_intent::resume_preflight(*starts,named_cert_p->uuid,get_arg(args,"uuid",""),args.count("uuid"));
    if(preflight.mode==luma::start_intent::launch_mode::rejected){tree.put("root.<xmlattr>.status_code",409);tree.put("root.<xmlattr>.luma_error_code",preflight.error);return;}
#endif
    auto current_appid = proc::proc.running();
    if (current_appid == 0) {
      tree.put("root.resume", 0);
      tree.put("root.<xmlattr>.status_code", 503);
      tree.put("root.<xmlattr>.status_message", "No running app to resume");

      return;
    }

    if (
      args.find("rikey"s) == std::end(args) ||
      args.find("rikeyid"s) == std::end(args)
    ) {
      tree.put("root.resume", 0);
      tree.put("root.<xmlattr>.status_code", 400);
      tree.put("root.<xmlattr>.status_message", "Missing a required resume parameter");

      return;
    }

    // Newer Moonlight clients send localAudioPlayMode on /resume too,
    // so we should use it if it's present in the args and there are
    // no active sessions we could be interfering with.
    const bool no_active_sessions {rtsp_stream::session_count() == 0};
    if (no_active_sessions && args.find("localAudioPlayMode"s) != std::end(args)) {
      host_audio = util::from_view(get_arg(args, "localAudioPlayMode"));
    }
    auto launch_session = make_launch_session(host_audio, false, args, named_cert_p);
#ifdef LUMA_MANAGED_UI
    std::string start_error;
    if(!claim_start(args,named_cert_p,"resume",std::to_string(current_appid),proc::proc.get_running_app_uuid(),launch_session,start_error)){
      tree.put("root.<xmlattr>.status_code",409);tree.put("root.<xmlattr>.luma_error_code",start_error);return;
    }
    auto start_reservation=util::fail_guard([&]{release_start_reservation(launch_session->start_scope);});
#endif


    if (!proc::proc.allow_client_commands || !named_cert_p->allow_client_commands) {
      launch_session->client_do_cmds.clear();
      launch_session->client_undo_cmds.clear();
    }

    if (config::input.enable_input_only_mode && current_appid == proc::input_only_app_id) {
      launch_session->input_only = true;
    }

#ifdef LUMA_MANAGED_UI
    if (no_active_sessions) {
      if (!proc::proc.prepare_display(launch_session, nullptr, true)) {
        tree.put("root.resume", 0);
        tree.put("root.<xmlattr>.status_code", 503);
        tree.put("root.<xmlattr>.status_message", "The streaming display could not be prepared.");
        tree.put("root.<xmlattr>.luma_error_code", luma::start_failure::request_code());
        return;
      }
#else
    if (no_active_sessions && !proc::proc.virtual_display) {
      // We want to prepare display only if there are no active sessions
      // and the current session isn't virtual display at the moment.
      // This should be done before probing encoders as it could change the active displays.
      display_device::configure_display(config::video, *launch_session);
#endif

      // Probe encoders again before streaming to ensure our chosen
      // encoder matches the active GPU (which could have changed
      // due to hotplugging, driver crash, primary monitor change,
      // or any number of other factors).
#ifdef LUMA_MANAGED_UI
      if(!managed_start_allowed(launch_session->start_scope,launch_session->unique_id)){tree.put("root.<xmlattr>.status_code",409);tree.put("root.<xmlattr>.luma_error_code","cancelled");return;}
#endif
      if (video::probe_encoders()) {
        tree.put("root.resume", 0);
        tree.put("root.<xmlattr>.status_code", 503);
        tree.put("root.<xmlattr>.status_message", "Failed to initialize video capture/encoding. Is a display connected and turned on?");
#ifdef LUMA_MANAGED_UI
        luma::start_failure::reject("encoderUnavailable");
        tree.put("root.<xmlattr>.luma_error_code",luma::start_failure::request_code());
#endif

        return;
      }
    }

    auto encryption_mode = net::encryption_mode_for_address(request->remote_endpoint().address());
    if (!launch_session->rtsp_cipher && encryption_mode == config::ENCRYPTION_MODE_MANDATORY) {
      BOOST_LOG(error) << "Rejecting client that cannot comply with mandatory encryption requirement"sv;

      tree.put("root.<xmlattr>.status_code", 403);
      tree.put("root.<xmlattr>.status_message", "Encryption is mandatory for this host but unsupported by the client");
      tree.put("root.gamesession", 0);

      return;
    }

    tree.put("root.<xmlattr>.status_code", 200);
    tree.put("root.sessionUrl0", launch_session->rtsp_url_scheme + net::addr_to_url_escaped_string(request->local_endpoint().address()) + ':' + std::to_string(net::map_port(rtsp_stream::RTSP_SETUP_PORT)));
    tree.put("root.resume", 1);

#ifdef LUMA_MANAGED_UI
    if(!publish_start(launch_session,start_error)){
      tree.put("root.<xmlattr>.status_code",409);tree.put("root.<xmlattr>.luma_error_code",start_error);tree.put("root.gamesession",0);tree.put("root.resume",0);return;
    }
#endif
    rtsp_stream::launch_session_raise(launch_session);

#if defined SUNSHINE_TRAY && SUNSHINE_TRAY >= 1
    system_tray::update_tray_client_connected(named_cert_p->name);
#endif
  }

  void cancel(resp_https_t response, req_https_t request) {
    print_req<SunshineHTTPS>(request);

    pt::ptree tree;
    auto g = util::fail_guard([&]() {
      std::ostringstream data;

      pt::write_xml(data, tree);
      response->write(data.str());
      response->close_connection_after_response = true;
    });

    auto named_cert_p = get_verified_cert(request);
    if (!(named_cert_p->perm & PERM::launch)) {
      BOOST_LOG(debug) << "Permission CancelApp denied for [" << named_cert_p->name << "] (" << (uint32_t)named_cert_p->perm << ")";

      tree.put("root.resume", 0);
      tree.put("root.<xmlattr>.status_code", 403);
      tree.put("root.<xmlattr>.status_message", "Permission denied");

      return;
    }

#ifdef LUMA_MANAGED_UI
    tree.put("root.cancel",0);tree.put("root.<xmlattr>.status_code",409);
    tree.put("root.<xmlattr>.status_message","Use the session-scoped close action.");return;
#endif
    tree.put("root.cancel", 1);
    tree.put("root.<xmlattr>.status_code", 200);

    rtsp_stream::terminate_sessions();

    if (proc::proc.running() > 0) {
      proc::proc.terminate();
    }

    // The config needs to be reverted regardless of whether "proc::proc.terminate()" was called or not.
    display_device::revert_configuration();
  }

  void appasset(resp_https_t response, req_https_t request) {
    print_req<SunshineHTTPS>(request);

    auto fg = util::fail_guard([&]() {
      response->write(SimpleWeb::StatusCode::server_error_internal_server_error);
      response->close_connection_after_response = true;
    });

    auto named_cert_p = get_verified_cert(request);

    if (!(named_cert_p->perm & PERM::_all_actions)) {
      BOOST_LOG(debug) << "Permission Get AppAsset denied for [" << named_cert_p->name << "] (" << (uint32_t)named_cert_p->perm << ")";

      fg.disable();
      response->write(SimpleWeb::StatusCode::client_error_unauthorized);
      response->close_connection_after_response = true;
      return;
    }

    auto args = request->parse_query_string();
    auto app_image = proc::proc.get_app_image(util::from_view(get_arg(args, "appid")));

    fg.disable();

    std::ifstream in(app_image, std::ios::binary);
    SimpleWeb::CaseInsensitiveMultimap headers;
    headers.emplace("Content-Type", "image/png");
    response->write(SimpleWeb::StatusCode::success_ok, in, headers);
    response->close_connection_after_response = true;
  }

  void getClipboard(resp_https_t response, req_https_t request) {
    print_req<SunshineHTTPS>(request);

    auto named_cert_p = get_verified_cert(request);

    if (
      !(named_cert_p->perm & PERM::_allow_view)
      || !(named_cert_p->perm & PERM::clipboard_read)
    ) {
      BOOST_LOG(debug) << "Permission Read Clipboard denied for [" << named_cert_p->name << "] (" << (uint32_t)named_cert_p->perm << ")";

      response->write(SimpleWeb::StatusCode::client_error_unauthorized);
      response->close_connection_after_response = true;
      return;
    }

    auto args = request->parse_query_string();
    auto clipboard_type = get_arg(args, "type");
    if (clipboard_type != "text"sv) {
      BOOST_LOG(debug) << "Clipboard type [" << clipboard_type << "] is not supported!";

      response->write(SimpleWeb::StatusCode::client_error_bad_request);
      response->close_connection_after_response = true;
      return;
    }

    std::list<std::string> connected_uuids = rtsp_stream::get_all_session_uuids();

    bool found = !connected_uuids.empty();

    if (found) {
      found = (std::find(connected_uuids.begin(), connected_uuids.end(), named_cert_p->uuid) != connected_uuids.end());
    }

    if (!found) {
      BOOST_LOG(debug) << "Client ["<< named_cert_p->name << "] trying to get clipboard is not connected to a stream";

      response->write(SimpleWeb::StatusCode::client_error_forbidden);
      response->close_connection_after_response = true;
      return;
    }

    std::string content = platf::get_clipboard();
    response->write(content);
    return;
  }

  void
  setClipboard(resp_https_t response, req_https_t request) {
    print_req<SunshineHTTPS>(request);

    auto named_cert_p = get_verified_cert(request);

    if (
      !(named_cert_p->perm & PERM::_allow_view)
      || !(named_cert_p->perm & PERM::clipboard_set)
    ) {
      BOOST_LOG(debug) << "Permission Write Clipboard denied for [" << named_cert_p->name << "] (" << (uint32_t)named_cert_p->perm << ")";

      response->write(SimpleWeb::StatusCode::client_error_unauthorized);
      response->close_connection_after_response = true;
      return;
    }

    auto args = request->parse_query_string();
    auto clipboard_type = get_arg(args, "type");
    if (clipboard_type != "text"sv) {
      BOOST_LOG(debug) << "Clipboard type [" << clipboard_type << "] is not supported!";

      response->write(SimpleWeb::StatusCode::client_error_bad_request);
      response->close_connection_after_response = true;
      return;
    }

    std::list<std::string> connected_uuids = rtsp_stream::get_all_session_uuids();

    bool found = !connected_uuids.empty();

    if (found) {
      found = (std::find(connected_uuids.begin(), connected_uuids.end(), named_cert_p->uuid) != connected_uuids.end());
    }

    if (!found) {
      BOOST_LOG(debug) << "Client ["<< named_cert_p->name << "] trying to set clipboard is not connected to a stream";

      response->write(SimpleWeb::StatusCode::client_error_forbidden);
      response->close_connection_after_response = true;
      return;
    }

    std::string content = request->content.string();

    bool success = platf::set_clipboard(content);

    if (!success) {
      BOOST_LOG(debug) << "Setting clipboard failed!";

      response->write(SimpleWeb::StatusCode::server_error_internal_server_error);
      response->close_connection_after_response = true;
    }

    response->write();
    return;
  }

  void setup(const std::string &pkey, const std::string &cert) {
    conf_intern.pkey = pkey;
    conf_intern.servercert = cert;
  }

  void start() {
    auto shutdown_event = mail::man->event<bool>(mail::shutdown);

    auto port_http = net::map_port(PORT_HTTP);
    auto port_https = net::map_port(PORT_HTTPS);
    auto address_family = net::af_from_enum_string(config::sunshine.address_family);

    bool clean_slate = config::sunshine.flags[config::flag::FRESH_STATE];

    if (!clean_slate) {
      load_state();
    }

    auto pkey = file_handler::read_file(config::nvhttp.pkey.c_str());
    auto cert = file_handler::read_file(config::nvhttp.cert.c_str());
    setup(pkey, cert);

#ifdef LUMA_MANAGED_UI
    // Journal startup/recovery completed on main before any native listener.
    start_cleanup.store(std::make_shared<scoped_cleanup_worker>());
    schedule_start_expiry(managed_start_journal());
#endif

    // resume doesn't always get the parameter "localAudioPlayMode"
    // launch will store it in host_audio
    bool host_audio {};

    https_server_t https_server {config::nvhttp.cert, config::nvhttp.pkey};
    http_server_t http_server;

    // Verify certificates after establishing connection
    https_server.verify = [](req_https_t req, SSL *ssl) {
#ifdef LUMA_MANAGED_UI
      if(luma::trust_recovery::admission_blocked())return false;
      std::lock_guard native_client_lock(managed_pairing_mutex);
#endif
      crypto::x509_t x509 {
#if OPENSSL_VERSION_MAJOR >= 3
        SSL_get1_peer_certificate(ssl)
#else
        SSL_get_peer_certificate(ssl)
#endif
      };
      if (!x509) {
        BOOST_LOG(info) << "unknown -- denied"sv;
        return false;
      }

      bool verified = false;
      p_named_cert_t named_cert_p;

      auto fg = util::fail_guard([&]() {
        char subject_name[256];

        X509_NAME_oneline(X509_get_subject_name(x509.get()), subject_name, sizeof(subject_name));

        if (verified) {
          BOOST_LOG(debug) << subject_name << " -- "sv << "verified, device name: "sv << named_cert_p->name;
        } else {
          BOOST_LOG(debug) << subject_name << " -- "sv << "denied"sv;
        }

      });

      auto err_str = cert_chain.verify(x509.get(), named_cert_p);
      if (err_str) {
        BOOST_LOG(warning) << "SSL Verification error :: "sv << err_str;
        return verified;
      }

      verified = true;
      req->userp = named_cert_p;

      return true;
    };

    https_server.on_verify_failed = [](resp_https_t resp, req_https_t req) {
      pt::ptree tree;
      auto g = util::fail_guard([&]() {
        std::ostringstream data;

        pt::write_xml(data, tree);
        resp->write(data.str());
        resp->close_connection_after_response = true;
      });

      tree.put("root.<xmlattr>.status_code"s, 401);
      tree.put("root.<xmlattr>.query"s, req->path);
      tree.put("root.<xmlattr>.status_message"s, "The client is not authorized. Certificate verification failed."s);
    };

    https_server.default_resource["GET"] = not_found<SunshineHTTPS>;
    https_server.resource["^/serverinfo$"]["GET"] = serverinfo<SunshineHTTPS>;
    https_server.resource["^/pair$"]["GET"] = pair<SunshineHTTPS>;
    https_server.resource["^/applist$"]["GET"] = applist;
    https_server.resource["^/appasset$"]["GET"] = appasset;
    https_server.resource["^/launch$"]["GET"] = [&host_audio](auto resp, auto req) {
      launch(host_audio, resp, req);
    };
    https_server.resource["^/resume$"]["GET"] = [&host_audio](auto resp, auto req) {
      resume(host_audio, resp, req);
    };
    https_server.resource["^/cancel$"]["GET"] = cancel;
    https_server.resource["^/actions/clipboard$"]["GET"] = getClipboard;
    https_server.resource["^/actions/clipboard$"]["POST"] = setClipboard;

#ifdef LUMA_MANAGED_UI
    // TLS userp can outlive revocation and HTTP keepalive. Revalidate every
    // protected GameStream request against live native certificate authority.
    for(auto& route:https_server.resource)for(auto& method:route.second) {
      auto execute=method.second;auto rejected=https_server.on_verify_failed;
      method.second=[execute,rejected](resp_https_t response,req_https_t request){
        if(!managed_request_allowed(request)){rejected(response,request);return;}
        execute(response,request);
      };
    }
#endif
    https_server.config.reuse_address = true;
    https_server.config.address = net::af_to_any_address_string(address_family);
    https_server.config.port = port_https;

    http_server.default_resource["GET"] = not_found<SimpleWeb::HTTP>;
    http_server.resource["^/serverinfo$"]["GET"] = serverinfo<SimpleWeb::HTTP>;
    http_server.resource["^/pair$"]["GET"] = pair<SimpleWeb::HTTP>;

    http_server.config.reuse_address = true;
    http_server.config.address = net::af_to_any_address_string(address_family);
    http_server.config.port = port_http;

    auto accept_and_run = [&](auto *http_server) {
      try {
        http_server->start();
      } catch (boost::system::system_error &err) {
        // It's possible the exception gets thrown after calling http_server->stop() from a different thread
        if (shutdown_event->peek()) {
          return;
        }

        BOOST_LOG(fatal) << "Couldn't start http server on ports ["sv << port_https << ", "sv << port_https << "]: "sv << err.what();
        shutdown_event->raise(true);
        return;
      }
    };
    std::thread ssl {accept_and_run, &https_server};
    std::thread tcp {accept_and_run, &http_server};

    // Wait for any event
    shutdown_event->view();

#ifdef LUMA_MANAGED_UI
    { std::lock_guard<std::recursive_mutex> lock(managed_pairing_mutex); map_id_sess.clear(); }
#else
    map_id_sess.clear();
#endif

    https_server.stop();
    http_server.stop();

    ssl.join();
    tcp.join();
  }

  std::string request_otp(const std::string& passphrase, const std::string& deviceName) {
    if (passphrase.size() < 4) {
      return "";
    }

    one_time_pin = crypto::rand_alphabet(4, "0123456789"sv);
    otp_passphrase = passphrase;
    otp_device_name = deviceName;
    otp_creation_time = std::chrono::steady_clock::now();

    return one_time_pin;
  }

  void
  erase_all_clients() {
#ifdef LUMA_MANAGED_UI
    std::lock_guard native_client_lock(managed_pairing_mutex);
#endif
    client_t client;
    client_root = client;
    cert_chain.clear();
    save_state();
    load_state();
  }

  void stop_session(stream::session_t& session, bool graceful) {
    if (graceful) {
      stream::session::graceful_stop(session);
    } else {
      stream::session::stop(session);
    }
  }

  bool find_and_stop_session(const std::string& uuid, bool graceful) {
    auto session = rtsp_stream::find_session(uuid);
    if (session) {
      stop_session(*session, graceful);
      return true;
    }
    return false;
  }

  void update_session_info(stream::session_t& session, const std::string& name, const crypto::PERM newPerm) {
    stream::session::update_device_info(session, name, newPerm);
  }

  bool find_and_udpate_session_info(const std::string& uuid, const std::string& name, const crypto::PERM newPerm) {
    auto session = rtsp_stream::find_session(uuid);
    if (session) {
      update_session_info(*session, name, newPerm);
      return true;
    }
    return false;
  }

  bool update_device_info(
    const std::string& uuid,
    const std::string& name,
    const std::string& display_mode,
    const cmd_list_t& do_cmds,
    const cmd_list_t& undo_cmds,
    const crypto::PERM newPerm,
    const bool enable_legacy_ordering,
    const bool allow_client_commands,
    const bool always_use_virtual_display
  ) {
    find_and_udpate_session_info(uuid, name, newPerm);
#ifdef LUMA_MANAGED_UI
    std::lock_guard native_client_lock(managed_pairing_mutex);
#endif
    client_t &client = client_root;
    auto it = client.named_devices.begin();
    for (; it != client.named_devices.end(); ++it) {
      auto named_cert_p = *it;
      if (named_cert_p->uuid == uuid) {
        named_cert_p->name = name;
        named_cert_p->display_mode = display_mode;
        named_cert_p->perm = newPerm;
        named_cert_p->do_cmds = do_cmds;
        named_cert_p->undo_cmds = undo_cmds;
        named_cert_p->enable_legacy_ordering = enable_legacy_ordering;
        named_cert_p->allow_client_commands = allow_client_commands;
        named_cert_p->always_use_virtual_display = always_use_virtual_display;
        save_state();
        return true;
      }
    }

    return false;
  }

  bool unpair_client(const std::string_view uuid) {
#ifdef LUMA_MANAGED_UI
    // Recovery may never clear a different Host's configured trust file.
    if(luma::trust_recovery::admission_blocked()&&!luma::trust_recovery::owns_state(config::nvhttp.file_state))return false;
#endif
    bool removed = false;
    {
#ifdef LUMA_MANAGED_UI
    std::lock_guard native_client_lock(managed_pairing_mutex);
#endif
    client_t &client = client_root;
    for (auto it = client.named_devices.begin(); it != client.named_devices.end();) {
      if ((*it)->uuid == uuid) {
        it = client.named_devices.erase(it);
        removed = true;
      } else {
        ++it;
      }
    }

    save_state();
    load_state();
    }

    if (removed) {
      auto session = rtsp_stream::find_session(uuid);
      if (session) {
        stop_session(*session, true);
      }

#ifndef LUMA_MANAGED_UI
      if (client_root.named_devices.empty())proc::proc.terminate();
#endif
    }

    return removed;
  }
}  // namespace nvhttp

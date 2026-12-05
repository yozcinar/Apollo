/**
 * @file src/process.cpp
 * @brief Definitions for the startup and shutdown of the apps started by a streaming Session.
 */
#define BOOST_BIND_GLOBAL_PLACEHOLDERS

#ifndef BOOST_PROCESS_VERSION
 #define BOOST_PROCESS_VERSION 1
#endif
// standard includes
#include <filesystem>
#include <string>
#include <thread>
#include <vector>

// lib includes
#include <boost/algorithm/string.hpp>
#include <boost/crc.hpp>
#include <boost/filesystem.hpp>
#include <boost/program_options/parsers.hpp>
#include <boost/property_tree/json_parser.hpp>
#include <boost/property_tree/ptree.hpp>
#include <openssl/evp.h>
#include <openssl/sha.h>

// local includes
#include "config.h"
#include "luma_driver_gate.h"
#include "crypto.h"
#include "display_device.h"
#include "file_handler.h"
#include "logging.h"
#include "platform/common.h"
#include "process.h"
#include "luma_game_placement.h"
#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
#include "luma_session_lifecycle_v2.h"
#endif
#include "nvhttp.h"
#include "luma_display_modes.h"
#include "httpcommon.h"
#include "system_tray.h"
#include "utility.h"
#include "video.h"
#include "uuid.h"
#include "luma_display_guard.h"

#ifdef _WIN32
  // from_utf8() string conversion function
  #include "platform/windows/misc.h"
  #include "platform/windows/utils.h"

  // _SH constants for _wfsopen()
  #include <share.h>
#endif

#define DEFAULT_APP_IMAGE_PATH SUNSHINE_ASSETS_DIR "/box.png"

namespace proc {
  using namespace std::literals;
  namespace pt = boost::property_tree;

  luma::session_fence managed_session;
  proc_t proc;

  int input_only_app_id = -1;
  std::string input_only_app_id_str;
  int terminate_app_id = -1;
  std::string terminate_app_id_str;

#ifdef _WIN32
  VDISPLAY::DRIVER_STATUS vDisplayDriverStatus = VDISPLAY::DRIVER_STATUS::UNKNOWN;

  void onVDisplayWatchdogFailed() {
    vDisplayDriverStatus = VDISPLAY::DRIVER_STATUS::WATCHDOG_FAILED;
    VDISPLAY::closeVDisplayDevice();
  }

  void initVDisplayDriver() {
    vDisplayDriverStatus = VDISPLAY::openVDisplayDevice();
    if (vDisplayDriverStatus == VDISPLAY::DRIVER_STATUS::OK) {
      if (!VDISPLAY::startPingThread(onVDisplayWatchdogFailed)) {
        onVDisplayWatchdogFailed();
        return;
      }
    }
  }
#endif

  class deinit_t: public platf::deinit_t {
  public:
    ~deinit_t() {
      proc.terminate();
    }
  };

  std::unique_ptr<platf::deinit_t> init() {
    return std::make_unique<deinit_t>();
  }

  void terminate_process_group(boost::process::v1::child &proc, boost::process::v1::group &group, std::chrono::seconds exit_timeout) {
    if (group.valid() && platf::process_group_running((std::uintptr_t) group.native_handle())) {
      if (exit_timeout.count() > 0) {
        // Request processes in the group to exit gracefully
        if (platf::request_process_group_exit((std::uintptr_t) group.native_handle())) {
          // If the request was successful, wait for a little while for them to exit.
          BOOST_LOG(info) << "Successfully requested the app to exit. Waiting up to "sv << exit_timeout.count() << " seconds for it to close."sv;

          // group::wait_for() and similar functions are broken and deprecated, so we use a simple polling loop
          while (platf::process_group_running((std::uintptr_t) group.native_handle()) && (--exit_timeout).count() >= 0) {
            std::this_thread::sleep_for(1s);
          }

          if (exit_timeout.count() < 0) {
            BOOST_LOG(warning) << "App did not fully exit within the timeout. Terminating the app's remaining processes."sv;
          } else {
            BOOST_LOG(info) << "All app processes have successfully exited."sv;
          }
        } else {
          BOOST_LOG(info) << "App did not respond to a graceful termination request. Forcefully terminating the app's processes."sv;
        }
      } else {
        BOOST_LOG(info) << "No graceful exit timeout was specified for this app. Forcefully terminating the app's processes."sv;
      }

      // We always call terminate() even if we waited successfully for all processes above.
      // This ensures the process group state is consistent with the OS in boost.
      std::error_code ec;
      group.terminate(ec);
      group.detach();
    }

    if (proc.valid()) {
      // avoid zombie process
      proc.detach();
    }
  }

  boost::filesystem::path find_working_directory(const std::string &cmd, const boost::process::v1::environment &env) {
    // Parse the raw command string into parts to get the actual command portion
#ifdef _WIN32
    auto parts = boost::program_options::split_winmain(cmd);
#else
    auto parts = boost::program_options::split_unix(cmd);
#endif
    if (parts.empty()) {
      BOOST_LOG(error) << "Unable to parse command: "sv << cmd;
      return boost::filesystem::path();
    }

    BOOST_LOG(debug) << "Parsed target ["sv << parts.at(0) << "] from command ["sv << cmd << ']';

    // If the target is a URL, don't parse any further here
    if (parts.at(0).find("://") != std::string::npos) {
      return boost::filesystem::path();
    }

    // If the cmd path is not an absolute path, resolve it using our PATH variable
    boost::filesystem::path cmd_path(parts.at(0));
    if (!cmd_path.is_absolute()) {
      cmd_path = boost::process::v1::search_path(parts.at(0));
      if (cmd_path.empty()) {
        BOOST_LOG(error) << "Unable to find executable ["sv << parts.at(0) << "]. Is it in your PATH?"sv;
        return boost::filesystem::path();
      }
    }

    BOOST_LOG(debug) << "Resolved target ["sv << parts.at(0) << "] to path ["sv << cmd_path << ']';

    // Now that we have a complete path, we can just use parent_path()
    return cmd_path.parent_path();
  }

  void proc_t::launch_input_only() {
    std::lock_guard lifecycle_lock(managed_session.mutex);
    if(managed_session.closing||managed_session.preparing_display||managed_session.start_pending()) return;
    managed_session.cleared();
    _app_id = input_only_app_id;
    _app_name = "Remote Input";
    _app.uuid = REMOTE_INPUT_UUID;
    _app.terminate_on_pause = true;
    allow_client_commands = false;
    placebo = true;

#if defined SUNSHINE_TRAY && SUNSHINE_TRAY >= 1
    system_tray::update_tray_playing(_app_name);
#endif
  }

#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
  static bool luma_group_has_processes(const boost::process::v1::group& group);
#endif
  int proc_t::execute(const ctx_t& app, std::shared_ptr<rtsp_stream::launch_session_t> launch_session) {
    std::unique_lock lifecycle_lock(managed_session.mutex);
    if(managed_session.closing || managed_session.preparing_display || managed_session.close_recovery_pending) return 503;
#ifdef LUMA_MANAGED_UI
    if((managed_session.start_pending()&&managed_session.start_operation!=launch_session->start_scope.operation)||!nvhttp::managed_start_allowed(launch_session->start_scope,launch_session->unique_id)) {
#if defined(_WIN32)
      if(launch_session->existing_only&&luma::start_failure::request_code().empty()){
        const auto proof=managed_session.start_effects.existing_proof(launch_session->start_scope);
        luma::start_failure::request_code()=proof&&proof->valid()?"cancelled":"identityUnavailable";
      }
#endif
      return 503;
    }
#endif
#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
    std::shared_ptr<luma::lifecycle::existing_target_proof> existing_pin;
    if(launch_session->existing_only){
      existing_pin=std::dynamic_pointer_cast<luma::lifecycle::existing_target_proof>(managed_session.start_effects.existing_proof(launch_session->start_scope));
      const auto state=managed_session.snapshot();
      const bool pin_valid=existing_pin&&existing_pin->valid();
      if(!luma::start_intent::existing_process_slot_clean(pin_valid,!state.session.empty()||_app_id>0,
           _process.valid(),luma_group_has_processes(_process_group),bool(_launch_session)||!_adopted_game.empty(),!_app.prep_cmds.empty())){
        if(luma::start_failure::request_code().empty())luma::start_failure::request_code()=pin_valid?"sessionChanged":"identityUnavailable";
        return 503;
      }
    }
#endif
#ifdef LUMA_MANAGED_UI
    if(!launch_session->start_scope.empty()&&!managed_session.start_effects.enter(launch_session->start_scope))return 503;
#endif
#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
    if(!launch_session->existing_only)
#endif
    {
      if (_app_id == input_only_app_id) {
        terminate(false, false);
        std::this_thread::sleep_for(1s);
      } else {
        // Ensure starting from a clean slate
        terminate(false, false);
      }
    }

    _app = app;
#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
    luma::start_intent::restrict_existing_commands(launch_session->existing_only,_app,*launch_session);
#endif
    _app_id = util::from_view(app.id);
    _app_name = app.name;
    _launch_session = launch_session;
    managed_session.opened({launch_session->start_scope.empty()?uuid_util::uuid_t::generate().string():launch_session->start_scope.session, app.uuid, app.id, app.name, launch_session->unique_id});
    allow_client_commands = app.allow_client_commands;
#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
    auto game_identity=luma::game_process::catalog(app.uuid,app.cmd);
    if(launch_session->existing_only)_adopted_game={existing_pin->identity};
    else _adopted_game=luma::game_process::scan(game_identity.paths);
    _adopted_scope=managed_session.snapshot();
    const bool adopting_game=!_adopted_game.empty();
    if(adopting_game)BOOST_LOG(info)<<"Luma adopting running game without launch command session="<<_adopted_scope.session<<" app="<<_adopted_scope.app<<" pid="<<_adopted_game.front().pid;
#else
    const bool adopting_game=false;
#endif


    uint32_t client_width = launch_session->width ? launch_session->width : 1920;
    uint32_t client_height = launch_session->height ? launch_session->height : 1080;

    uint32_t render_width = client_width;
    uint32_t render_height = client_height;

    int scale_factor = launch_session->scale_factor;
    if (_app.scale_factor != 100) {
      scale_factor = _app.scale_factor;
    }

    if (scale_factor != 100) {
      render_width *= ((float)scale_factor / 100);
      render_height *= ((float)scale_factor / 100);

      // Chop the last bit to ensure the scaled resolution is even numbered
      // Most odd resolutions won't work well
      render_width &= ~1;
      render_height &= ~1;
    }

    launch_session->width = render_width;
    launch_session->height = render_height;

    this->initial_display = config::video.output_name;
    // Executed when returning from function
    auto fg = util::fail_guard([&]() {
      // Restore to user defined output name
      config::video.output_name = this->initial_display;
#ifdef LUMA_MANAGED_UI
      // Cancel preserves the exact game/process, even if it spawned just before
      // cancellation. The independent scoped cleanup owns display/stream drain.
      if(!launch_session->start_scope.empty()&&!nvhttp::managed_start_allowed(launch_session->start_scope,launch_session->unique_id))return;
#endif
      terminate();
#if !defined(_WIN32) || !defined(LUMA_MANAGED_UI)
      display_device::revert_configuration();
#endif
    });

    if (!app.gamepad.empty()) {
      _saved_input_config = std::make_shared<config::input_t>(config::input);
      if (app.gamepad == "disabled") {
        config::input.controller = false;
      } else {
        config::input.controller = true;
        config::input.gamepad = app.gamepad;
      }
    }

#ifdef LUMA_MANAGED_UI
#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
    if(!launch_session->existing_only&&game_identity.steam&&game_identity.paths.empty()){
      luma::start_failure::reject("gameIdentityUnavailable");return 503;
    }
#endif
    if (!prepare_display(launch_session, &lifecycle_lock)) {
      release_display(launch_session->display_owner);
      managed_session.cleared();
      if(!launch_session->start_scope.empty())managed_session.finish_start_operation(launch_session->start_scope.operation);
      return 503;
    }
#else
#ifdef _WIN32
    if (
      config::video.headless_mode        // Headless mode
      || launch_session->virtual_display // User requested virtual display
      || _app.virtual_display            // App is configured to use virtual display
      || !video::allow_encoder_probing() // No active display presents
    ) {
      if (vDisplayDriverStatus != VDISPLAY::DRIVER_STATUS::OK) {
        // Try init driver again
        initVDisplayDriver();
      }
      if(vDisplayDriverStatus!=VDISPLAY::DRIVER_STATUS::OK&&(config::video.headless_mode||launch_session->virtual_display||_app.virtual_display))return luma::start_failure::reject("driverUnavailable");

      if (vDisplayDriverStatus == VDISPLAY::DRIVER_STATUS::OK) {
        // Try set the render adapter matching the capture adapter if user has specified one
        if (!config::video.adapter_name.empty()) {
          VDISPLAY::setRenderAdapterByName(platf::from_utf8(config::video.adapter_name));
        }

        std::string device_name;
        std::string device_uuid_str;
        uuid_util::uuid_t device_uuid;

        if (_app.use_app_identity) {
          device_name = _app.name;
          if (_app.per_client_app_identity) {
            device_uuid = uuid_util::uuid_t::parse(launch_session->unique_id);
            auto app_uuid = uuid_util::uuid_t::parse(_app.uuid);

            // Use XOR to mix the two UUIDs
            device_uuid.b64[0] ^= app_uuid.b64[0];
            device_uuid.b64[1] ^= app_uuid.b64[1];

            device_uuid_str = device_uuid.string();
          } else {
            device_uuid_str = _app.uuid;
            device_uuid = uuid_util::uuid_t::parse(_app.uuid);
          }
        } else {
          device_name = launch_session->device_name;
          device_uuid_str = launch_session->unique_id;
          device_uuid = uuid_util::uuid_t::parse(launch_session->unique_id);
        }

        memcpy(&launch_session->display_guid, &device_uuid, sizeof(GUID));

        int target_fps = launch_session->fps ? launch_session->fps : 60000;

        if (target_fps < 1000) {
          target_fps *= 1000;
        }

        if (config::video.double_refreshrate) {
          target_fps *= 2;
        }

        std::wstring vdisplayName = VDISPLAY::createVirtualDisplay(
          device_uuid_str.c_str(),
          device_name.c_str(),
          render_width,
          render_height,
          target_fps,
          launch_session->display_guid
        );

        // No matter we get the display name or not, the virtual display might still be created.
        // We need to track it properly to remove the display when the session terminates.
        launch_session->virtual_display = true;

        if (!vdisplayName.empty()) {
          BOOST_LOG(info) << "Virtual Display created at " << vdisplayName;

          // Don't change display settings when no params are given
          if (launch_session->width && launch_session->height && launch_session->fps) {
            // Apply display settings
            VDISPLAY::changeDisplaySettings(vdisplayName.c_str(), render_width, render_height, target_fps);
          }

          // Check the ISOLATED DISPLAY configuration setting and rearrange the displays
          if (config::video.isolated_virtual_display_option == true) {
            // Apply the isolated display settings
            VDISPLAY::changeDisplaySettings2(vdisplayName.c_str(), render_width, render_height, target_fps, true);
          }

          // Set virtual_display to true when everything went fine
          this->virtual_display = true;
          this->display_name = platf::to_utf8(vdisplayName);

          // When using virtual display, we don't care which display user configured to use.
          // So we always set output_name to the newly created virtual display as a workaround for
          // empty name when probing graphics cards.

          config::video.output_name = display_device::map_display_name(this->display_name);
        } else {
          BOOST_LOG(warning) << "Virtual Display creation failed, or cannot get created display name in time!";
        }
      } else {
        // Driver isn't working so we don't need to track virtual display.
        launch_session->virtual_display = false;
      }
    }

    display_device::configure_display(config::video, *launch_session);

    // We should not preserve display state when using virtual display.
    // It is already handled by Windows properly.
    if (this->virtual_display) {
      display_device::reset_persistence();
    }

#else

    display_device::configure_display(config::video, *launch_session);

#endif

#endif

    // Probe encoders again before streaming to ensure our chosen
    // encoder matches the active GPU (which could have changed
    // due to hotplugging, driver crash, primary monitor change,
    // or any number of other factors).
    if (rtsp_stream::session_count() == 0 && video::probe_encoders()) {
      if (config::video.ignore_encoder_probe_failure) {
        BOOST_LOG(warning) << "Encoder probe failed, but continuing due to user configuration.";
      } else {
#ifdef LUMA_MANAGED_UI
        luma::start_failure::reject("encoderUnavailable");
#endif
        return 503;
      }
    }

    std::string fps_str;
    char fps_buf[8];
    snprintf(fps_buf, sizeof(fps_buf), "%.3f", (float)launch_session->fps / 1000.0f);
    fps_str = fps_buf;

    // Add Stream-specific environment variables
    // Sunshine Compatibility
    _env["SUNSHINE_APP_ID"] = _app.id;
    _env["SUNSHINE_APP_NAME"] = _app.name;
    _env["SUNSHINE_CLIENT_WIDTH"] = std::to_string(render_width);
    _env["SUNSHINE_CLIENT_HEIGHT"] = std::to_string(render_height);
    _env["SUNSHINE_CLIENT_FPS"] = config::sunshine.envvar_compatibility_mode ? std::to_string(std::round((float)launch_session->fps / 1000.0f)) : fps_str;
    _env["SUNSHINE_CLIENT_HDR"] = launch_session->enable_hdr ? "true" : "false";
    _env["SUNSHINE_CLIENT_GCMAP"] = std::to_string(launch_session->gcmap);
    _env["SUNSHINE_CLIENT_HOST_AUDIO"] = launch_session->host_audio ? "true" : "false";
    _env["SUNSHINE_CLIENT_ENABLE_SOPS"] = launch_session->enable_sops ? "true" : "false";

    _env["APOLLO_APP_ID"] = _app.id;
    _env["APOLLO_APP_NAME"] = _app.name;
    _env["APOLLO_APP_UUID"] = _app.uuid;
    _env["APOLLO_APP_STATUS"] = "STARTING";
    _env["APOLLO_CLIENT_UUID"] = launch_session->unique_id;
    _env["APOLLO_CLIENT_NAME"] = launch_session->device_name;
    _env["APOLLO_CLIENT_WIDTH"] = std::to_string(render_width);
    _env["APOLLO_CLIENT_HEIGHT"] = std::to_string(render_height);
    _env["APOLLO_CLIENT_RENDER_WIDTH"] = std::to_string(launch_session->width);
    _env["APOLLO_CLIENT_RENDER_HEIGHT"] = std::to_string(launch_session->height);
    _env["APOLLO_CLIENT_SCALE_FACTOR"] = std::to_string(scale_factor);
    _env["APOLLO_CLIENT_FPS"] = fps_str;
    _env["APOLLO_CLIENT_HDR"] = launch_session->enable_hdr ? "true" : "false";
    _env["APOLLO_CLIENT_GCMAP"] = std::to_string(launch_session->gcmap);
    _env["APOLLO_CLIENT_HOST_AUDIO"] = launch_session->host_audio ? "true" : "false";
    _env["APOLLO_CLIENT_ENABLE_SOPS"] = launch_session->enable_sops ? "true" : "false";

    int channelCount = launch_session->surround_info & (65535);
    switch (channelCount) {
      case 2:
        _env["SUNSHINE_CLIENT_AUDIO_CONFIGURATION"] = "2.0";
        _env["APOLLO_CLIENT_AUDIO_CONFIGURATION"] = "2.0";
        break;
      case 6:
        _env["SUNSHINE_CLIENT_AUDIO_CONFIGURATION"] = "5.1";
        _env["APOLLO_CLIENT_AUDIO_CONFIGURATION"] = "5.1";
        break;
      case 8:
        _env["SUNSHINE_CLIENT_AUDIO_CONFIGURATION"] = "7.1";
        _env["APOLLO_CLIENT_AUDIO_CONFIGURATION"] = "7.1";
        break;
    }
    _env["SUNSHINE_CLIENT_AUDIO_SURROUND_PARAMS"] = launch_session->surround_params;
    _env["APOLLO_CLIENT_AUDIO_SURROUND_PARAMS"] = launch_session->surround_params;

    if (!_app.output.empty() && _app.output != "null"sv) {
#ifdef _WIN32
      // fopen() interprets the filename as an ANSI string on Windows, so we must convert it
      // to UTF-16 and use the wchar_t variants for proper Unicode log file path support.
      auto woutput = platf::from_utf8(_app.output);

      // Use _SH_DENYNO to allow us to open this log file again for writing even if it is
      // still open from a previous execution. This is required to handle the case of a
      // detached process executing again while the previous process is still running.
      _pipe.reset(_wfsopen(woutput.c_str(), L"a", _SH_DENYNO));
#else
      _pipe.reset(fopen(_app.output.c_str(), "a"));
#endif
    }

    std::error_code ec;
    _app_prep_begin = std::begin(_app.prep_cmds);
#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
    if(adopting_game&&game_identity.legacy_lifecycle)_app_prep_begin=std::end(_app.prep_cmds);
#endif
    _app_prep_it = _app_prep_begin;

    for (; _app_prep_it != std::end(_app.prep_cmds); ++_app_prep_it) {
      auto &cmd = *_app_prep_it;

      // Skip empty commands
      if (cmd.do_cmd.empty()) {
        continue;
      }

      boost::filesystem::path working_dir = _app.working_dir.empty() ?
                                              find_working_directory(cmd.do_cmd, _env) :
                                              boost::filesystem::path(_app.working_dir);
      BOOST_LOG(info) << "Executing Do Cmd: ["sv << cmd.do_cmd << "] elevated: " << cmd.elevated;
#ifdef LUMA_MANAGED_UI
      if(!nvhttp::managed_start_allowed(launch_session->start_scope,launch_session->unique_id))return 503;
#endif
      auto child = platf::run_command(cmd.elevated, true, cmd.do_cmd, working_dir, _env, _pipe.get(), ec, nullptr);

      if (ec) {
        BOOST_LOG(error) << "Couldn't run ["sv << cmd.do_cmd << "]: System: "sv << ec.message();
        // We don't want any prep commands failing launch of the desktop.
        // This is to prevent the issue where users reboot their PC and need to log in with Sunshine.
        // permission_denied is typically returned when the user impersonation fails, which can happen when user is not signed in yet.
        if (!(_app.cmd.empty() && ec == std::errc::permission_denied)) {
#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
          luma::start_failure::reject(ec == std::errc::permission_denied ? "gamePreparationDenied" : "gamePreparationFailed");
#endif
          return -1;
        }
      }

#ifdef LUMA_MANAGED_UI
      if(!launch_session->start_scope.empty()){
        while(child.running()){
          if(!nvhttp::managed_start_allowed(launch_session->start_scope,launch_session->unique_id)){
            std::error_code stop_error;child.terminate(stop_error);
            const bool exited=!stop_error&&child.wait_for(std::chrono::milliseconds(100));
            if(!exited)nvhttp::managed_start_effect_unknown(launch_session->start_scope);
            return 503;
          }
          child.wait_for(std::chrono::milliseconds(100));
        }
      }else
#endif
      child.wait();
      auto ret = child.exit_code();
      if (ret != 0 && ec != std::errc::permission_denied) {
        BOOST_LOG(error) << '[' << cmd.do_cmd << "] failed with code ["sv << ret << ']';
#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
        luma::start_failure::reject("gamePreparationFailed");
#endif
        return -1;
      }
    }

    _env["APOLLO_APP_STATUS"] = "RUNNING";

    for (auto &cmd : _app.detached) {
#ifdef LUMA_MANAGED_UI
      if(!nvhttp::managed_start_allowed(launch_session->start_scope,launch_session->unique_id))return 503;
#endif
      boost::filesystem::path working_dir = _app.working_dir.empty() ?
                                              find_working_directory(cmd, _env) :
                                              boost::filesystem::path(_app.working_dir);
      BOOST_LOG(info) << "Spawning ["sv << cmd << "] in ["sv << working_dir << ']';
      auto child = platf::run_command(_app.elevated, true, cmd, working_dir, _env, _pipe.get(), ec, nullptr);
      if (ec) {
        BOOST_LOG(warning) << "Couldn't spawn ["sv << cmd << "]: System: "sv << ec.message();
      } else {
        child.detach();
      }
    }

#ifdef LUMA_MANAGED_UI
    if(!nvhttp::managed_start_allowed(launch_session->start_scope,launch_session->unique_id))return 503;
#endif
    if (_app.cmd.empty() || adopting_game) {
      BOOST_LOG(info) << "No commands configured, showing desktop..."sv;
      placebo = true;
    } else {
      boost::filesystem::path working_dir = _app.working_dir.empty() ?
                                              find_working_directory(_app.cmd, _env) :
                                              boost::filesystem::path(_app.working_dir);
      BOOST_LOG(info) << "Executing: ["sv << _app.cmd << "] in ["sv << working_dir << ']';
      _process = platf::run_command(_app.elevated, true, _app.cmd, working_dir, _env, _pipe.get(), ec, &_process_group);
      if (ec) {
        BOOST_LOG(warning) << "Couldn't run ["sv << _app.cmd << "]: System: "sv << ec.message();
#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
        luma::start_failure::reject(ec == std::errc::permission_denied ? "gameLaunchDenied" : "gameLaunchFailed");
#endif
        return -1;
      }
    }

    _app_launch_time = std::chrono::steady_clock::now();

  #ifdef _WIN32
    const auto hdr_scope=launch_session->start_scope;
    const auto hdr_display=this->display_name;
#ifdef LUMA_MANAGED_UI
    const auto hdr_lease=luma::display_guard::active_token;
#endif
    auto resetHDRThread = std::thread([this, hdr_scope, hdr_display,
#ifdef LUMA_MANAGED_UI
      hdr_lease,
#endif
      enable_hdr = launch_session->enable_hdr]{
#ifdef LUMA_MANAGED_UI
      if(!hdr_scope.empty()){
        // Every delayed callback keeps the complete immutable owner. It cannot
        // discover a successor's display through mutable proc_t fields.
        for(int attempt=0;attempt<30&&is_changing_settings_going_to_fail();++attempt){
          if(!nvhttp::managed_start_allowed(hdr_scope))return;
          std::this_thread::sleep_for(100ms);
        }
        std::lock_guard lock(managed_session.mutex);
        const luma::display_owner expected{hdr_scope.session,hdr_scope.app,hdr_scope.client,hdr_scope.stream};
        if(!nvhttp::managed_start_allowed(hdr_scope)||luma::display_guard::active_owner!=expected||
          luma::display_guard::active_token!=hdr_lease||this->display_name!=hdr_display||hdr_display.empty())return;
        auto name=platf::from_utf8(hdr_display);
        initial_hdr=VDISPLAY::getDisplayHDRByName(name.c_str());mode_changed_display=hdr_display;
        if(config::video.dd.hdr_option==config::video_t::dd_t::hdr_option_e::automatic){
          VDISPLAY::setDisplayHDRByName(name.c_str(),false);
          if(enable_hdr&&nvhttp::managed_start_allowed(hdr_scope))VDISPLAY::setDisplayHDRByName(name.c_str(),true);
        }else if(initial_hdr&&nvhttp::managed_start_allowed(hdr_scope)){
          VDISPLAY::setDisplayHDRByName(name.c_str(),false);
          if(nvhttp::managed_start_allowed(hdr_scope))VDISPLAY::setDisplayHDRByName(name.c_str(),true);
        }
        return;
      }
#endif
      // Windows doesn't seem to be able to set HDR correctly when a display is just connected / changed resolution,
      // so we have tooggle HDR for the virtual display manually after a delay.
      auto retryInterval = 200ms;
      while (is_changing_settings_going_to_fail()) {
        if (retryInterval > 2s) {
          BOOST_LOG(warning) << "Restoring HDR settings failed due to retry timeout!";
          return;
        }
        std::this_thread::sleep_for(retryInterval);
        retryInterval *= 2;
      }

      retryInterval = 200ms;
      while (this->display_name.empty()) {
        if (retryInterval > 2s) {
          BOOST_LOG(warning) << "Not getting current display in time! HDR will not be toggled.";
          return;
        }
        std::this_thread::sleep_for(retryInterval);
        retryInterval *= 2;
      }

      // We should have got the actual streaming display by now
      std::string currentDisplay = this->display_name;
      auto currentDisplayW = platf::from_utf8(currentDisplay);

      initial_hdr = VDISPLAY::getDisplayHDRByName(currentDisplayW.c_str());

      if (config::video.dd.hdr_option == config::video_t::dd_t::hdr_option_e::automatic) {
        mode_changed_display = currentDisplay;

        // Try turn off HDR whatever
        // As we always have to apply the workaround by turining off HDR first
        VDISPLAY::setDisplayHDRByName(currentDisplayW.c_str(), false);

        if (enable_hdr) {
          if (VDISPLAY::setDisplayHDRByName(currentDisplayW.c_str(), true)) {
            BOOST_LOG(info) << "HDR enabled for display " << currentDisplay;
          } else {
            BOOST_LOG(info) << "HDR enable failed for display " << currentDisplay;
          }
        }
      } else if (initial_hdr) {
        if (VDISPLAY::setDisplayHDRByName(currentDisplayW.c_str(), false) && VDISPLAY::setDisplayHDRByName(currentDisplayW.c_str(), true)) {
          BOOST_LOG(info) << "HDR toggled successfully for display " << currentDisplay;
        } else {
          BOOST_LOG(info) << "HDR toggle failed for display " << currentDisplay;
        }
      }
    });

    resetHDRThread.detach();
  #endif

    fg.disable();

#if defined SUNSHINE_TRAY && SUNSHINE_TRAY >= 1
    system_tray::update_tray_playing(_app.name);
#endif

    return 0;
  }

#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
  static bool luma_group_has_processes(const boost::process::v1::group& group) {
    if(!group.valid())return false;
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info{};
    // A default Windows process group owns a valid, EMPTY Job Object.
    // Query failures remain busy, never an excuse to close an unknown group.
    if(!QueryInformationJobObject(group.native_handle(),JobObjectBasicAccountingInformation,&info,sizeof(info),nullptr))return true;
    return info.ActiveProcesses!=0;
  }
#endif

  int proc_t::running() {
    std::lock_guard lifecycle_lock(managed_session.mutex);
#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
    if(managed_session.can_reconcile_recovery(luma::display_guard::active_owner)){
      if(!release_display(luma::display_guard::active_owner)&&luma::display_guard::recovery_failed()){
        static ULONGLONG last_retry=0;const auto now=GetTickCount64();
        if(now-last_retry>=15000){last_retry=now;luma::display_guard::retry_recovery();}
      }
    }
#endif
    if(managed_session.preparing_display||managed_session.suppress_reaping())return _app_id;
#ifndef _WIN32
    // On POSIX OSes, we must periodically wait for our children to avoid
    // them becoming zombies. This must be synchronized carefully with
    // calls to bp::wait() and platf::process_group_running() which both
    // invoke waitpid() under the hood.
    auto reaper = util::fail_guard([]() {
      while (waitpid(-1, nullptr, WNOHANG) > 0);
    });
#endif

    if (placebo) {
#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
      if(!managed_session.closing&&_launch_session&&
         luma::guard_policy::empty_desktop(_app.name,placebo,!_app.cmd.empty(),bool(_process),luma_group_has_processes(_process_group),!_app.detached.empty())&&
         rtsp_stream::get_all_session_uuids().empty()&&!luma::display_guard::owns_current_lease()){
        const auto expected=_launch_session->display_owner;
        // Preserve the unexpected-disconnect grace while a lease is current.
        // Once the guardian has finished, reconcile the orphan in the Host,
        // regardless of whether the Mac survived to send its release request.
        if((luma::display_guard::active_token.empty()||release_display(expected))&&finish_empty_desktop(expected)){
          luma::display_guard::log("reaped restored idle Desktop session="+expected.session+" stream="+expected.stream);
          return 0;
        }
      }
      if(!_adopted_game.empty()&&!std::any_of(_adopted_game.begin(),_adopted_game.end(),luma::game_process::alive)){terminate();return 0;}
#endif
      return _app_id;
    } else if (_app.wait_all && _process_group && platf::process_group_running((std::uintptr_t) _process_group.native_handle())) {
      // The app is still running if any process in the group is still running
      return _app_id;
    } else if (_process.running()) {
      // The app is still running only if the initial process launched is still running
      return _app_id;
    } else if (_app.auto_detach && std::chrono::steady_clock::now() - _app_launch_time < 5s) {
      BOOST_LOG(info) << "App exited with code ["sv << _process.native_exit_code() << "] within 5 seconds of launch. Treating the app as a detached command."sv;
      BOOST_LOG(info) << "Adjust this behavior in the Applications tab or apps.json if this is not what you want."sv;
      placebo = true;

    #if defined SUNSHINE_TRAY && SUNSHINE_TRAY >= 1
      if (_process.native_exit_code() != 0) {
        system_tray::update_tray_launch_error(proc::proc.get_last_run_app_name(), _process.native_exit_code());
      }
    #endif

      return _app_id;
    }

    // Perform cleanup actions now if needed
    if (_process) {
      terminate();
    }

    return 0;
  }

  bool proc_t::prepare_display(std::shared_ptr<rtsp_stream::launch_session_t> launch_session, std::unique_lock<std::recursive_mutex>* outer_lock, bool resuming_game) {
    if(!luma::driver_gate::available())return luma::start_failure::reject("driverBusy");

    std::unique_lock lifecycle_lock(managed_session.mutex);
#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
    if(managed_session.preparing_display)return luma::start_failure::reject("displayLeaseBusy");
    if((managed_session.start_pending()&&managed_session.start_operation!=launch_session->start_scope.operation)||!nvhttp::managed_start_allowed(launch_session->start_scope,launch_session->unique_id))return luma::start_failure::reject("cancelled");
    if(!launch_session->start_scope.empty()&&!managed_session.start_effects.enter(launch_session->start_scope))return luma::start_failure::reject("cancelled");
    auto complete_release=[&](){
      if(release_display())return true;
      bool recovery_failed=luma::display_guard::recovery_failed();
      luma::display_guard::retry_recovery();
      auto expected=managed_session.snapshot();auto ticket=luma::display_guard::pending_release();
      managed_session.preparing_display=true;
      lifecycle_lock.unlock();if(outer_lock)outer_lock->unlock();
      luma::display_guard::await_release(ticket,6000);
      if(outer_lock)outer_lock->lock();lifecycle_lock.lock();
      managed_session.preparing_display=false;
      auto now=managed_session.snapshot();
      if(ticket&&!ticket->token.empty()&&!luma::display_guard::active_token.empty()&&ticket->token!=luma::display_guard::active_token)return luma::start_failure::reject("displayLeaseBusy");
      if(now.session!=expected.session||now.app!=expected.app||now.owner!=expected.owner)return luma::start_failure::reject("displayLeaseBusy");
      if(!release_display())return luma::start_failure::reject(recovery_failed||luma::display_guard::recovery_failed()?"displayRestoreFailed":"displayRestorePending");
      return true;
    };
    if(luma::display_guard::release_pending()&&!complete_release())return false;
#endif
    #if defined(_WIN32) && defined(LUMA_MANAGED_UI)
    luma::start_failure::begin(launch_session->unique_id);
    #endif
    auto owner_state=managed_session.snapshot();
    if(!nvhttp::managed_start_allowed(launch_session->start_scope,launch_session->unique_id))return luma::start_failure::reject("cancelled");
    launch_session->display_owner={owner_state.session,owner_state.app,owner_state.owner,std::to_string(launch_session->id)};
    // Preparation is not an established stream. Failed retries cannot cancel recovery.
#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
    if(this->virtual_display && !luma::display_guard::owns_current_lease()) {
      this->virtual_display=false;this->display_name.clear();
      if(_launch_session)_launch_session->virtual_display=false;
      config::video.output_name=initial_display;
    }
#endif
#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
    if (!luma::display_guard::begin(launch_session->display_owner)) {
      BOOST_LOG(error) << "Luma display guardian could not arm. Display preparation stopped before changing topology.";
      return false;
    }
    if(!launch_session->start_scope.empty()){
      const auto token=luma::display_guard::active_token;
      const auto owner=launch_session->display_owner;
      lifecycle_lock.unlock();if(outer_lock)outer_lock->unlock();
      const bool bound=nvhttp::bind_start_lease(launch_session->start_scope,token);
      if(outer_lock)outer_lock->lock();lifecycle_lock.lock();
      if(!bound||luma::display_guard::active_token!=token||luma::display_guard::active_owner!=owner||
         !nvhttp::managed_start_allowed(launch_session->start_scope,launch_session->unique_id))return luma::start_failure::reject("cancelled");
    }

#endif
    auto place_adopted=[&](){
#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
      using games_t=std::vector<luma::game_process::identity>;
      const auto context=luma::game_placement::classify(launch_session->input_only,resuming_game,!_app.cmd.empty(),
        !_adopted_game.empty(),_process.valid(),luma_group_has_processes(_process_group),!_app.detached.empty());
      bool target_found=false,candidate_found=false,verified=false;
      const char* why="notRequired";
      auto current_owner=[&](){return luma::game_placement::owner_current(managed_session.snapshot(),owner_state,_app.uuid,
        launch_session->unique_id,launch_session->display_owner,nvhttp::managed_start_allowed(launch_session->start_scope,launch_session->unique_id));};
      auto resolve=[&](){
        games_t games;why="candidateUnavailable";if(!current_owner()){why="ownerChanged";return games;}
        const auto catalog=luma::game_process::catalog(_app.uuid,_app.cmd);
        if(catalog.paths.empty())return games;
        if(_process.valid()){
          auto handle=_process.native_handle();auto path=luma::game_process::image(handle);
          if(luma::game_placement::game_image(catalog.paths,path,luma::game_process::same_path)){
            luma::game_process::identity game{(DWORD)_process.id(),luma::game_process::creation(handle),path};
            if(luma::game_process::alive(game))games.push_back(std::move(game));
          }
        }
        if(games.empty()){
          auto observed=luma::game_process::observe(catalog.paths);
          // Indirect launchers use the existing exact-path, same-OS-session
          // catalog supplier. Ambiguous instances never select an arbitrary PID.
          games=luma::game_placement::candidates(games,observed.games,observed.valid);
        }
        return games;
      };
      auto place=[&](const games_t&games){
        candidate_found=!games.empty();why="ownerChanged";
        if(!current_owner())return false;
        if(!_adopted_game.empty()){
          auto now=managed_session.snapshot();
          if(now.session!=_adopted_scope.session||now.app!=_adopted_scope.app||now.owner!=_adopted_scope.owner)return false;
        }
        const auto token=luma::display_guard::active_token;
        luma::display_guard::lease_gate gate(token);why="targetUnavailable";
        auto still_current=[&](){return luma::game_placement::operation_current(gate.locked,current_owner(),luma::display_guard::active_token==token,
          luma::display_guard::matches_owner(launch_session->display_owner),luma::display_guard::owns_current_lease());};
        if(!still_current())return false;
        auto target=[&](){
          std::wstring name;if(!still_current())return name;
          const auto lease=luma::display_guard::read();
          const auto&owner=launch_session->display_owner;
          if(!luma::game_placement::lease_current(lease,token,owner))return name;
          const auto topology=luma::display_guard::query();
          const int width=launch_session->width?launch_session->width:1920,height=launch_session->height?launch_session->height:1080;
          const int fps=launch_session->fps<1000?launch_session->fps*1000:launch_session->fps;
          name=luma::game_placement::target_name(topology,lease,width,height,fps,luma::display_guard::owned,luma::display_guard::source_name);
          return still_current()?name:std::wstring{};
        };
        const auto name=target();target_found=!name.empty();if(!target_found)return false;
        why="placementUnverified";
        if(!luma::game_process::place(games,name,still_current))return false;
        verified=still_current()&&target()==name;why=verified?"verified":"targetChanged";return verified;
      };
      bool okay=false;
      try{okay=luma::game_placement::prepare(context,_adopted_game,resolve,place);}
      catch(...){why="verificationUnavailable";}
      luma::display_guard::log(std::string("game placement context=")+(context==luma::game_placement::context::desktop?"desktop":resuming_game?"resume":"initial")+
        " targetFound="+(target_found?"true":"false")+" candidateFound="+(candidate_found?"true":"false")+
        " verified="+(verified?"true":"false")+" reason="+why);
      if(!okay)return luma::start_failure::reject("gameWindowUnavailable");
#endif
      return true;
    };
    bool prepared=false;
    auto failed_prepare=util::fail_guard([&]{if(!prepared){
#ifdef LUMA_MANAGED_UI
if(!launch_session->start_scope.empty()&&!nvhttp::managed_start_allowed(launch_session->start_scope,launch_session->unique_id)){
  (void)release_display(launch_session->display_owner);
  return;
}
#endif
#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
if(luma::start_failure::request_code().empty())luma::start_failure::reject("virtualDisplayUnavailable");
#endif
BOOST_LOG(error)<<"Luma display preparation failed; restoring the owned display lease.";(void)release_display(launch_session->display_owner);}});
    const auto render_width = launch_session->width ? launch_session->width : 1920;
    const auto render_height = launch_session->height ? launch_session->height : 1080;
#ifdef _WIN32
    if (this->virtual_display && _launch_session) {
      const int fps=launch_session->fps<1000?launch_session->fps*1000:launch_session->fps;
      const int previous_fps=_launch_session->fps<1000?_launch_session->fps*1000:_launch_session->fps;
      DEVMODEW mode{};mode.dmSize=sizeof(mode);
      bool current=EnumDisplaySettingsW(platf::from_utf8(this->display_name).c_str(),ENUM_CURRENT_SETTINGS,&mode);
      bool unchanged=current&&mode.dmPelsWidth==render_width&&mode.dmPelsHeight==render_height&&
        mode.dmDisplayFrequency==(DWORD)((fps+500)/1000)&&_launch_session->width==render_width&&_launch_session->height==render_height&&previous_fps==fps;
      if(unchanged){
        launch_session->display_guid=_launch_session->display_guid;launch_session->virtual_display=true;
        config::video.output_name=display_device::map_display_name(this->display_name);
#ifdef LUMA_MANAGED_UI
        if(!luma::display_guard::apply_session_dpi(render_width,render_height,launch_session->stream_options))return false;
#endif
        _launch_session=launch_session;if(!place_adopted())return false;if(!nvhttp::managed_start_allowed(launch_session->start_scope,launch_session->unique_id))return luma::start_failure::reject("cancelled");prepared=true;return true;
      }
#ifdef LUMA_MANAGED_UI
      // Measured on the actual SudoVDA driver: advertised modes can change in
      // place, while new custom dimensions may be rejected. Never assume that
      // an API success or the integer GDI rate proves the requested CCD mode.
      bool advertised=false;DEVMODEW listed{};listed.dmSize=sizeof(listed);
      auto own_name=platf::from_utf8(this->display_name);
      for(DWORD i=0;i<512&&EnumDisplaySettingsW(own_name.c_str(),i,&listed);i++){
        if(listed.dmPelsWidth==render_width&&listed.dmPelsHeight==render_height&&listed.dmDisplayFrequency==(DWORD)((fps+500)/1000)){advertised=true;break;}
      }
      if(advertised){
        luma::display_guard::lease_gate gate(luma::display_guard::active_token);
        if(gate.locked&&luma::display_guard::owns_current_lease()&&luma::display_guard::matches_owner(launch_session->display_owner)){
          auto code=VDISPLAY::changeDisplaySettings(own_name.c_str(),render_width,render_height,fps);
          bool exact=false;
          if(!code){auto lease=luma::display_guard::read();auto topology=luma::display_guard::query();
            for(const auto&path:topology.paths){
              if(!luma::display_guard::owned(path,lease)||path.sourceInfo.modeInfoIdx>=topology.modes.size())continue;
              const auto&mode=topology.modes[path.sourceInfo.modeInfoIdx].sourceMode;
              exact=mode.width==render_width&&mode.height==render_height&&path.targetInfo.refreshRate.Denominator&&
                (unsigned long long)path.targetInfo.refreshRate.Numerator*1000==(unsigned long long)fps*path.targetInfo.refreshRate.Denominator;
            }
          }
          if(exact){
            launch_session->display_guid=_launch_session->display_guid;launch_session->virtual_display=true;
            config::video.output_name=display_device::map_display_name(this->display_name);
            if(!luma::display_guard::apply_session_dpi(render_width,render_height,launch_session->stream_options))return false;
            display_device::reset_persistence();_launch_session=launch_session;if(!place_adopted())return false;prepared=true;
            luma::display_guard::log("in-place mode verified "+std::to_string(render_width)+"x"+std::to_string(render_height)+"@"+std::to_string(fps)+" session="+launch_session->display_owner.session+" stream="+launch_session->display_owner.stream);
            return true;
          }
          luma::display_guard::log("in-place mode not verified; owned recreation required code="+std::to_string(code));
        }
      }
#endif
      BOOST_LOG(info)<<"Luma recreating owned virtual display for changed stream mode "<<render_width<<"x"<<render_height<<"@"<<fps;
      // The driver's current IOCTL cannot advertise a profile mode array.
      // Unsupported/unverified custom modes retain owned recreation; the game
      // remains open and no seamless-image claim is made.
#ifdef LUMA_MANAGED_UI
      if(!complete_release()||!luma::display_guard::begin(launch_session->display_owner))return false;
#else
      if(VDISPLAY::changeDisplaySettings(platf::from_utf8(this->display_name).c_str(),render_width,render_height,fps)!=ERROR_SUCCESS)return false;
      launch_session->display_guid=_launch_session->display_guid;launch_session->virtual_display=true;
      config::video.output_name=display_device::map_display_name(this->display_name);
      display_device::configure_display(config::video,*launch_session);
      display_device::reset_persistence();_launch_session=launch_session;if(!place_adopted())return false;if(!nvhttp::managed_start_allowed(launch_session->start_scope,launch_session->unique_id))return luma::start_failure::reject("cancelled");prepared=true;return true;
#endif
    }
#endif
#ifdef _WIN32
    if (
      config::video.headless_mode        // Headless mode
      || launch_session->virtual_display // User requested virtual display
      || _app.virtual_display            // App is configured to use virtual display
      || !video::allow_encoder_probing() // No active display presents
    ) {
      if (vDisplayDriverStatus != VDISPLAY::DRIVER_STATUS::OK) {
        // Try init driver again
        initVDisplayDriver();
      }
      if(vDisplayDriverStatus!=VDISPLAY::DRIVER_STATUS::OK&&(config::video.headless_mode||launch_session->virtual_display||_app.virtual_display))return luma::start_failure::reject("driverUnavailable");

      if (vDisplayDriverStatus == VDISPLAY::DRIVER_STATUS::OK) {
        // Try set the render adapter matching the capture adapter if user has specified one
        if (!config::video.adapter_name.empty()) {
          VDISPLAY::setRenderAdapterByName(platf::from_utf8(config::video.adapter_name));
        }

        std::string device_name;
        std::string device_uuid_str;
        uuid_util::uuid_t device_uuid;

        if (_app.use_app_identity) {
          device_name = _app.name;
          if (_app.per_client_app_identity) {
            device_uuid = uuid_util::uuid_t::parse(launch_session->unique_id);
            auto app_uuid = uuid_util::uuid_t::parse(_app.uuid);

            // Use XOR to mix the two UUIDs
            device_uuid.b64[0] ^= app_uuid.b64[0];
            device_uuid.b64[1] ^= app_uuid.b64[1];

            device_uuid_str = device_uuid.string();
          } else {
            device_uuid_str = _app.uuid;
            device_uuid = uuid_util::uuid_t::parse(_app.uuid);
          }
        } else {
          device_name = launch_session->device_name;
          device_uuid_str = launch_session->unique_id;
          device_uuid = uuid_util::uuid_t::parse(launch_session->unique_id);
        }

        memcpy(&launch_session->display_guid, &device_uuid, sizeof(GUID));

        int target_fps = launch_session->fps ? launch_session->fps : 60000;

        if (target_fps < 1000) {
          target_fps *= 1000;
        }

        if (config::video.double_refreshrate) {
          target_fps *= 2;
        }

#ifdef LUMA_MANAGED_UI
        const auto preferred=luma::display_modes::base(render_width,render_height);
#else
        const std::pair<int,int> preferred{render_width,render_height};
#endif
        std::wstring vdisplayName = VDISPLAY::createVirtualDisplay(
          device_uuid_str.c_str(),
          device_name.c_str(),
          preferred.first,
          preferred.second,
          target_fps,
          launch_session->display_guid
        );

#ifdef LUMA_MANAGED_UI
        if (!vdisplayName.empty() && !luma::display_guard::bind(vdisplayName, launch_session->display_guid)) {
          (void)VDISPLAY::removeVirtualDisplay(launch_session->display_guid);
          (void)luma::display_guard::finish(launch_session->display_owner);
          BOOST_LOG(error) << "Luma virtual display ownership could not be recorded; topology was not changed.";
          return false;
        }
#endif

        // No matter we get the display name or not, the virtual display might still be created.
        // We need to track it properly to remove the display when the session terminates.
        launch_session->virtual_display = true;

        if (!vdisplayName.empty()) {
          BOOST_LOG(info) << "Virtual Display created at " << vdisplayName;

          // Don't change display settings when no params are given
          if (launch_session->width && launch_session->height && launch_session->fps) {
            // Apply display settings
#ifdef LUMA_MANAGED_UI
            luma::display_modes::record(vdisplayName,preferred.first,preferred.second,(target_fps+500)/1000);
            auto advertised=luma::display_modes::enumerate(vdisplayName);
            if(!luma::display_modes::contains(advertised,render_width,render_height,(target_fps+500)/1000) ||
               VDISPLAY::changeDisplaySettings(vdisplayName.c_str(), render_width, render_height, target_fps)!=ERROR_SUCCESS){
              luma::start_failure::reject("displayModeUnavailable");return false;
            }
#else
            VDISPLAY::changeDisplaySettings(vdisplayName.c_str(), render_width, render_height, target_fps);
#endif
          }

          // Check the ISOLATED DISPLAY configuration setting and rearrange the displays
          if (config::video.isolated_virtual_display_option == true) {
            // Apply the isolated display settings
            VDISPLAY::changeDisplaySettings2(vdisplayName.c_str(), render_width, render_height, target_fps, true);
          }

          // Set virtual_display to true when everything went fine
          this->virtual_display = true;
          this->display_name = platf::to_utf8(vdisplayName);

          // When using virtual display, we don't care which display user configured to use.
          // So we always set output_name to the newly created virtual display as a workaround for
          // empty name when probing graphics cards.

          config::video.output_name = display_device::map_display_name(this->display_name);
        } else {
          luma::start_failure::reject("virtualDisplayUnavailable");
          BOOST_LOG(error) << "Owned virtual display is not ready; physical display configuration was not changed.";
          return false;
        }
      } else {
        // Driver isn't working so we don't need to track virtual display.
        launch_session->virtual_display = false;
      }
    }

#ifdef LUMA_MANAGED_UI
    if(this->virtual_display){
      // Display geometry is an explicit Luma streaming intent, independent of
      // the optional "optimize game settings" flag. Applying topology with a
      // null resolution otherwise restores Windows' previous 16:9 mode.
      auto display_config=config::video;
      display_config.dd.resolution_option=config::video_t::dd_t::resolution_option_e::disabled;
      display_config.dd.refresh_rate_option=config::video_t::dd_t::refresh_rate_option_e::disabled;
      display_config.dd.mode_remapping={};
      auto parsed=display_device::parse_configuration(display_config,*launch_session);
      auto* exact=std::get_if<display_device::SingleDisplayConfiguration>(&parsed);
      if(!exact)return luma::start_failure::reject("displayModeUnavailable");
      exact->m_resolution=display_device::Resolution{(unsigned int)render_width,(unsigned int)render_height};
      const int hz=launch_session->fps<1000?launch_session->fps*1000:launch_session->fps;
      exact->m_refresh_rate=display_device::Rational{(unsigned int)hz,1000};
      display_device::configure_display(*exact);
    }else display_device::configure_display(config::video,*launch_session);
#else
    display_device::configure_display(config::video, *launch_session);
#endif

    // We should not preserve display state when using virtual display.
    // It is already handled by Windows properly.
    if (this->virtual_display) {
      display_device::reset_persistence();
#ifdef LUMA_MANAGED_UI
      // Topology scheduling has drained. Verify the actual owned source again,
      // after every topology writer and before capture/encoder initialization.
      const int hz=launch_session->fps<1000?launch_session->fps*1000:launch_session->fps;
      auto name=platf::from_utf8(this->display_name);
      DEVMODEW mode{};mode.dmSize=sizeof(mode);
      if(!EnumDisplaySettingsW(name.c_str(),ENUM_CURRENT_SETTINGS,&mode)||mode.dmPelsWidth!=render_width||mode.dmPelsHeight!=render_height||mode.dmDisplayFrequency!=(DWORD)((hz+500)/1000)){
        if(VDISPLAY::changeDisplaySettings(name.c_str(),render_width,render_height,hz)!=ERROR_SUCCESS)return luma::start_failure::reject("displayModeUnavailable");
      }
      bool verified=false;auto lease=luma::display_guard::read();auto topology=luma::display_guard::query();
      for(const auto&path:topology.paths){
        if(!luma::display_guard::owned(path,lease)||path.sourceInfo.modeInfoIdx>=topology.modes.size())continue;
        const auto&actual=topology.modes[path.sourceInfo.modeInfoIdx].sourceMode;
        verified=actual.width==render_width&&actual.height==render_height&&path.targetInfo.refreshRate.Denominator&&
          (unsigned long long)path.targetInfo.refreshRate.Numerator*1000==(unsigned long long)hz*path.targetInfo.refreshRate.Denominator;
      }
      if(!verified)return luma::start_failure::reject("displayModeUnavailable");
      if(!luma::display_guard::apply_session_dpi(render_width,render_height,launch_session->stream_options))return false;
      luma::display_guard::log("post-topology mode verified "+std::to_string(render_width)+"x"+std::to_string(render_height)+"@"+std::to_string(hz)+" session="+launch_session->display_owner.session+" stream="+launch_session->display_owner.stream);
#endif
    }

#else

    display_device::configure_display(config::video, *launch_session);

#endif

    _launch_session = launch_session;
#ifdef _WIN32
    if (config::video.headless_mode || _app.virtual_display || launch_session->virtual_display) {
      if (!this->virtual_display) {
        BOOST_LOG(error) << "Luma virtual display could not be prepared; physical desktop capture was not started.";
        return false;
      }
    }
#endif
    if(!place_adopted())return false;
    if(!nvhttp::managed_start_allowed(launch_session->start_scope,launch_session->unique_id))return luma::start_failure::reject("cancelled");
    prepared=true;
    return true;
  }

#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
  bool proc_t::release_managed_display(const luma::display_owner& owner) {
    std::lock_guard lifecycle_lock(managed_session.mutex);
    // Signal independent restoration even if the in-process driver cleanup
    // would fail. The guardian owns exact restoration and its virtual GUID.
    if(!luma::display_guard::finish(owner)) {
      BOOST_LOG(error)<<"Luma display restoration is pending in the independent guardian.";return false;
    }
    managed_session.close_display_restored(owner.session,owner.client);
    this->virtual_display=false;
    if(_launch_session)_launch_session->virtual_display=false;
    this->display_name.clear();config::video.output_name=initial_display;
    display_device::reset_persistence();
    return true;
  }
#endif

  bool proc_t::release_display(const luma::display_owner& owner) {
#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
    return release_managed_display(owner.empty()?luma::display_guard::active_owner:owner);
#else
    std::lock_guard lifecycle_lock(managed_session.mutex);
#ifdef _WIN32
    if(this->virtual_display&&_launch_session){
      if(!VDISPLAY::removeVirtualDisplay(_launch_session->display_guid))return false;
      this->virtual_display=false;_launch_session->virtual_display=false;
      this->display_name.clear();config::video.output_name=initial_display;
    }
#endif
    display_device::revert_configuration();return true;
#endif
  }

#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
  bool proc_t::finish_idle_desktop(const std::string& session, const std::string& app, const std::string& client) {
    std::lock_guard lifecycle_lock(managed_session.mutex);
    auto state=managed_session.snapshot();
    if(managed_session.preparing_display||managed_session.closing||!_launch_session||
       state.session!=session||state.app!=app||state.owner!=client)return false;
    // Reuse the immutable launch owner including its stream generation. This
    // can never select a game/process: finish_empty_desktop enforces that.
    return finish_empty_desktop(_launch_session->display_owner);
  }

  bool proc_t::finish_empty_desktop(const luma::display_owner& owner) {
    std::lock_guard lifecycle_lock(managed_session.mutex);
    auto state=managed_session.snapshot();
    if(!owner.session_matches(state.session,state.app,state.owner)||!_launch_session||_launch_session->display_owner!=owner){
      luma::display_guard::log("ignored stale empty Desktop finish session="+owner.session+" stream="+owner.stream);return false;
    }
    // Only an empty desktop placeholder can end here. Never close a game,
    // launcher, detached command, or process group through display release.
    if (!luma::guard_policy::empty_desktop(_app.name, placebo,
        !_app.cmd.empty(), bool(_process), luma_group_has_processes(_process_group), !_app.detached.empty())) return false;
    terminate(false, false);
    return true;
  }

#endif
  void proc_t::resume() {
    std::lock_guard lifecycle_lock(managed_session.mutex);
    BOOST_LOG(info) << "Session resuming for app [" << _app_name << "].";

    if (!_app.state_cmds.empty()) {
      auto exec_thread = std::thread([cmd_list = _app.state_cmds, app_working_dir = _app.working_dir, _env = _env]() mutable {

        _env["APOLLO_APP_STATUS"] = "RESUMING";

        std::error_code ec;
        auto _state_resume_it = std::begin(cmd_list);

        for (; _state_resume_it != std::end(cmd_list); ++_state_resume_it) {
          auto &cmd = *_state_resume_it;

          // Skip empty commands
          if (cmd.do_cmd.empty()) {
            continue;
          }

          boost::filesystem::path working_dir = app_working_dir.empty() ?
                                                  find_working_directory(cmd.do_cmd, _env) :
                                                  boost::filesystem::path(app_working_dir);
          BOOST_LOG(info) << "Executing Resume Cmd: ["sv << cmd.do_cmd << "] elevated: " << cmd.elevated;
          auto child = platf::run_command(cmd.elevated, true, cmd.do_cmd, working_dir, _env, nullptr, ec, nullptr);

          if (ec) {
            BOOST_LOG(error) << "Couldn't run ["sv << cmd.do_cmd << "]: System: "sv << ec.message();
            break;
          }

          child.wait();

          auto ret = child.exit_code();
          if (ret != 0 && ec != std::errc::permission_denied) {
            BOOST_LOG(error) << '[' << cmd.do_cmd << "] failed with code ["sv << ret << ']';
            break;
          }
        }
      });

      exec_thread.detach();
    }
  }

  void proc_t::pause() {
    std::lock_guard lifecycle_lock(managed_session.mutex);
    if (!running()) {
      BOOST_LOG(info) << "Session already stopped, do not run pause commands.";
      return;
    }

    if (_app.terminate_on_pause) {
      BOOST_LOG(info) << "Terminating app [" << _app_name << "] when all clients are disconnected. Pause commands are skipped.";
      terminate();
      return;
    }

    BOOST_LOG(info) << "Session pausing for app [" << _app_name << "].";

    if (!_app.state_cmds.empty()) {
      auto exec_thread = std::thread([cmd_list = _app.state_cmds, app_working_dir = _app.working_dir, _env = _env]() mutable {
        _env["APOLLO_APP_STATUS"] = "PAUSING";

        std::error_code ec;
        auto _state_pause_it = std::begin(cmd_list);

        for (; _state_pause_it != std::end(cmd_list); ++_state_pause_it) {
          auto &cmd = *_state_pause_it;

          // Skip empty commands
          if (cmd.undo_cmd.empty()) {
            continue;
          }

          boost::filesystem::path working_dir = app_working_dir.empty() ?
                                                  find_working_directory(cmd.undo_cmd, _env) :
                                                  boost::filesystem::path(app_working_dir);
          BOOST_LOG(info) << "Executing Pause Cmd: ["sv << cmd.undo_cmd << "] elevated: " << cmd.elevated;
          auto child = platf::run_command(cmd.elevated, true, cmd.undo_cmd, working_dir, _env, nullptr, ec, nullptr);

          if (ec) {
            BOOST_LOG(error) << "Couldn't run ["sv << cmd.undo_cmd << "]: System: "sv << ec.message();
            break;
          }

          child.wait();

          auto ret = child.exit_code();
          if (ret != 0 && ec != std::errc::permission_denied) {
            BOOST_LOG(error) << '[' << cmd.undo_cmd << "] failed with code ["sv << ret << ']';
            break;
          }
        }
      });

      exec_thread.detach();
    }

#if defined SUNSHINE_TRAY && SUNSHINE_TRAY >= 1
    system_tray::update_tray_pausing(proc::proc.get_last_run_app_name());
#endif
  }

  bool proc_t::close_gracefully() {
    std::lock_guard lifecycle_lock(managed_session.mutex);
#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
    if(!_adopted_game.empty()){
      auto state=managed_session.snapshot();
      if(state.session!=_adopted_scope.session||state.app!=_adopted_scope.app||state.owner!=_adopted_scope.owner)return false;
      if(!luma::game_process::close(_adopted_game,false))return false;
    }
#endif
    if (_process_group.valid() && platf::process_group_running((std::uintptr_t)_process_group.native_handle())) {
      if (!platf::request_process_group_exit((std::uintptr_t)_process_group.native_handle())) return false;
      auto deadline = std::chrono::steady_clock::now() + 5s;
      while (platf::process_group_running((std::uintptr_t)_process_group.native_handle())) {
        if (std::chrono::steady_clock::now() >= deadline) return false;
        std::this_thread::sleep_for(100ms);
      }
    }
    return true;
  }

#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
  luma::display_owner proc_t::session_display_owner()const{
    std::lock_guard lock(managed_session.mutex);
    return _launch_session?_launch_session->display_owner:luma::display_owner{};
  }
  bool proc_t::owns_session_display(const luma::display_owner&owner)const{
    std::lock_guard lock(managed_session.mutex);
    return _launch_session&&_launch_session->display_owner==owner;
  }
  std::shared_ptr<void> proc_t::detach_closed_session(const luma::display_owner& owner,bool force){
    std::lock_guard lock(managed_session.mutex);auto state=managed_session.snapshot();
    if(!owner.session_matches(state.session,state.app,state.owner)||!_launch_session||_launch_session->display_owner!=owner)return {};
    const bool restored=luma::display_guard::active_token.empty();
    if(!restored&&(!luma::display_guard::matches_owner(owner)||!luma::display_guard::release_pending()))return {};
    struct held_processes {
      boost::process::v1::child process;boost::process::v1::group group;
      ~held_processes(){if(process.valid())process.detach();if(group.valid())group.detach();}
    };
    // Closing the Host or retiring an operation must never force-kill an
    // unresolved game through its job handle. This is our exact per-game job.
    if(_process_group.valid()){
      JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
      if(!QueryInformationJobObject((HANDLE)_process_group.native_handle(),JobObjectExtendedLimitInformation,&limits,sizeof(limits),nullptr))return {};
      limits.BasicLimitInformation.LimitFlags&=~JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
      if(!SetInformationJobObject((HANDLE)_process_group.native_handle(),JobObjectExtendedLimitInformation,&limits,sizeof(limits)))return {};
    }
    auto held=std::make_shared<held_processes>();held->process=std::move(_process);held->group=std::move(_process_group);
    _process=boost::process::v1::child{};_process_group=boost::process::v1::group{};
    // Old prep undo commands have no PID/creation/exe fence; they are retired
    // rather than executed against a later game. Display restoration is owned
    // separately by the guardian; a pending recovery does not retain a session.
    _app_prep_it=_app_prep_begin;_pipe.reset();_adopted_game.clear();_adopted_scope={};
    if(force){if(held->group.valid())held->group.terminate();else if(held->process.valid())held->process.terminate();}
    virtual_display=false;
    placebo=false;_app_id=-1;_app_name.clear();_app={};_app_prep_begin=_app.prep_cmds.begin();_app_prep_it=_app_prep_begin;display_name.clear();if(restored)initial_display.clear();mode_changed_display.clear();_launch_session.reset();allow_client_commands=false;
    if(_saved_input_config){config::input=*_saved_input_config;_saved_input_config.reset();}
    if(restored)managed_session.close_display_restored(owner.session,owner.client);
    managed_session.cleared();return held;
  }

  bool proc_t::force_close_adopted_game(){
    std::lock_guard lock(managed_session.mutex);auto state=managed_session.snapshot();
    if(_adopted_game.empty())return true;
    if(state.session!=_adopted_scope.session||state.app!=_adopted_scope.app||state.owner!=_adopted_scope.owner)return false;
    return luma::game_process::close(_adopted_game,true);
  }
#endif

  void proc_t::terminate(bool immediate, bool needs_refresh) {
    std::lock_guard lifecycle_lock(managed_session.mutex);
#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
    const auto ending_owner=_launch_session?_launch_session->display_owner:luma::display_owner{};
#endif
    if(managed_session.close_recovery_pending){BOOST_LOG(warning)<<"Luma deferred destructive process cleanup until owned display recovery completes.";return;}
    managed_session.cleared();
#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
    // A disconnect/refresh/failure never closes an adopted game. Only the
    // authenticated, session-scoped end API can request normal/forced close.
    _adopted_game.clear();_adopted_scope={};
#endif
    std::error_code ec;
    placebo = false;

    if (!immediate) {
      terminate_process_group(_process, _process_group, _app.exit_timeout);
    }

    _process = boost::process::v1::child();
    _process_group = boost::process::v1::group();

    _env["APOLLO_APP_STATUS"] = "TERMINATING";

    for (; _app_prep_it != _app_prep_begin; --_app_prep_it) {
      auto &cmd = *(_app_prep_it - 1);

      if (cmd.undo_cmd.empty()) {
        continue;
      }

      boost::filesystem::path working_dir = _app.working_dir.empty() ?
                                              find_working_directory(cmd.undo_cmd, _env) :
                                              boost::filesystem::path(_app.working_dir);
      BOOST_LOG(info) << "Executing Undo Cmd: ["sv << cmd.undo_cmd << ']';
      auto child = platf::run_command(cmd.elevated, true, cmd.undo_cmd, working_dir, _env, _pipe.get(), ec, nullptr);

      if (ec) {
        BOOST_LOG(warning) << "System: "sv << ec.message();
      }

      child.wait();
      auto ret = child.exit_code();

      if (ret != 0) {
        BOOST_LOG(warning) << "Return code ["sv << ret << ']';
      }
    }

    _pipe.reset();

    bool has_run = _app_id > 0;

#ifdef _WIN32
    // Revert HDR state
    if (has_run && !mode_changed_display.empty()) {
      auto displayNameW = platf::from_utf8(mode_changed_display);
      if (VDISPLAY::setDisplayHDRByName(displayNameW.c_str(), initial_hdr)) {
        BOOST_LOG(info) << "HDR reverted for display " << mode_changed_display;
      } else {
        BOOST_LOG(info) << "HDR revert failed for display " << mode_changed_display;
      }
    }

#ifdef LUMA_MANAGED_UI
    bool used_virtual_display=virtual_display;
    (void)luma::display_guard::finish(ending_owner);
    if(proc::proc.get_last_run_app_name().length()>0&&has_run){display_device::reset_persistence();
#else
    bool used_virtual_display = vDisplayDriverStatus == VDISPLAY::DRIVER_STATUS::OK && _launch_session && _launch_session->virtual_display;
    if (used_virtual_display) {
      if (VDISPLAY::removeVirtualDisplay(_launch_session->display_guid)) {
        BOOST_LOG(info) << "Virtual Display removed successfully";
      } else if (this->virtual_display) {
        BOOST_LOG(warning) << "Virtual Display remove failed";
      } else {
        BOOST_LOG(warning) << "Virtual Display remove failed, but it seems it was not created correctly either.";
      }
    }

    // Only show the Stopped notification if we actually have an app to stop
    // Since terminate() is always run when a new app has started
    if (proc::proc.get_last_run_app_name().length() > 0 && has_run) {
      if (used_virtual_display) {
        display_device::reset_persistence();
      } else {
        display_device::revert_configuration();
      }
#endif
#else
    if (proc::proc.get_last_run_app_name().length() > 0 && has_run) {
      display_device::revert_configuration();
#endif

#if defined SUNSHINE_TRAY && SUNSHINE_TRAY >= 1
      system_tray::update_tray_stopped(proc::proc.get_last_run_app_name());
#endif
    }

    // Load the configured output_name first
    // to prevent the value being write to empty when the initial terminate happens
    if (!has_run && initial_display.empty()) {
      initial_display = config::video.output_name;
    } else {
      // Restore output name to its original value
      config::video.output_name = initial_display;
    }

    _app_id = -1;
    _app_name.clear();
    _app = {};
    display_name.clear();
    initial_display.clear();
    mode_changed_display.clear();
#if defined(_WIN32) && defined(LUMA_MANAGED_UI)
    (void)luma::display_guard::finish(ending_owner);
#endif
    _launch_session.reset();
    virtual_display = false;
    allow_client_commands = false;

    if (_saved_input_config) {
      config::input = *_saved_input_config;
      _saved_input_config.reset();
    }

    if (needs_refresh) {
      refresh(config::stream.file_apps, false);
    }
  }

  const std::vector<ctx_t> &proc_t::get_apps() const {
    return _apps;
  }

  std::vector<ctx_t> &proc_t::get_apps() {
    return _apps;
  }

  // Gets application image from application list.
  // Returns image from assets directory if found there.
  // Returns default image if image configuration is not set.
  // Returns http content-type header compatible image type.
  std::string proc_t::get_app_image(int app_id) {
    auto iter = std::find_if(_apps.begin(), _apps.end(), [&app_id](const auto app) {
      return app.id == std::to_string(app_id);
    });
    auto app_image_path = iter == _apps.end() ? std::string() : iter->image_path;

    return validate_app_image_path(app_image_path);
  }

  std::string proc_t::get_last_run_app_name() {
    return _app_name;
  }

  std::string proc_t::get_running_app_uuid() {
    std::lock_guard lifecycle_lock(managed_session.mutex);
    // Library refresh must not treat a stale cached UUID as an active app.
    return running()>0?_app.uuid:std::string{};
  }

  boost::process::environment proc_t::get_env() {
    return _env;
  }

  proc_t::~proc_t() {
    // It's not safe to call terminate() here because our proc_t is a static variable
    // that may be destroyed after the Boost loggers have been destroyed. Instead,
    // we return a deinit_t to main() to handle termination when we're exiting.
    // Once we reach this point here, termination must have already happened.
    assert(!placebo);
    assert(!_process.running());
  }

  std::string_view::iterator find_match(std::string_view::iterator begin, std::string_view::iterator end) {
    int stack = 0;

    --begin;
    do {
      ++begin;
      switch (*begin) {
        case '(':
          ++stack;
          break;
        case ')':
          --stack;
      }
    } while (begin != end && stack != 0);

    if (begin == end) {
      throw std::out_of_range("Missing closing bracket \')\'");
    }
    return begin;
  }

  std::string parse_env_val(boost::process::v1::native_environment &env, const std::string_view &val_raw) {
    auto pos = std::begin(val_raw);
    auto dollar = std::find(pos, std::end(val_raw), '$');

    std::stringstream ss;

    while (dollar != std::end(val_raw)) {
      auto next = dollar + 1;
      if (next != std::end(val_raw)) {
        switch (*next) {
          case '(':
            {
              ss.write(pos, (dollar - pos));
              auto var_begin = next + 1;
              auto var_end = find_match(next, std::end(val_raw));
              auto var_name = std::string {var_begin, var_end};

#ifdef _WIN32
              // Windows treats environment variable names in a case-insensitive manner,
              // so we look for a case-insensitive match here. This is critical for
              // correctly appending to PATH on Windows.
              auto itr = std::find_if(env.cbegin(), env.cend(), [&](const auto &e) {
                return boost::iequals(e.get_name(), var_name);
              });
              if (itr != env.cend()) {
                // Use an existing case-insensitive match
                var_name = itr->get_name();
              }
#endif

              ss << env[var_name].to_string();

              pos = var_end + 1;
              next = var_end;

              break;
            }
          case '$':
            ss.write(pos, (next - pos));
            pos = next + 1;
            ++next;
            break;
        }

        dollar = std::find(next, std::end(val_raw), '$');
      } else {
        dollar = next;
      }
    }

    ss.write(pos, (dollar - pos));

    return ss.str();
  }

  std::string validate_app_image_path(std::string app_image_path) {
    if (app_image_path.empty()) {
      return DEFAULT_APP_IMAGE_PATH;
    }

    // get the image extension and convert it to lowercase
    auto image_extension = std::filesystem::path(app_image_path).extension().string();
    boost::to_lower(image_extension);

    // return the default box image if extension is not "png"
    if (image_extension != ".png") {
      return DEFAULT_APP_IMAGE_PATH;
    }

    // check if image is in assets directory
    auto full_image_path = std::filesystem::path(SUNSHINE_ASSETS_DIR) / app_image_path;
    if (std::filesystem::exists(full_image_path)) {
      return full_image_path.string();
    } else if (app_image_path == "./assets/steam.png") {
      // handle old default steam image definition
      return SUNSHINE_ASSETS_DIR "/steam.png";
    }

    // check if specified image exists
    std::error_code code;
    if (!std::filesystem::exists(app_image_path, code)) {
      // return default box image if image does not exist
      BOOST_LOG(warning) << "Couldn't find app image at path ["sv << app_image_path << ']';
      return DEFAULT_APP_IMAGE_PATH;
    }

    // image is a png, and not in assets directory
    // return only "content-type" http header compatible image type
    return app_image_path;
  }

  std::optional<std::string> calculate_sha256(const std::string &filename) {
    crypto::md_ctx_t ctx {EVP_MD_CTX_create()};
    if (!ctx) {
      return std::nullopt;
    }

    if (!EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr)) {
      return std::nullopt;
    }

    // Read file and update calculated SHA
    char buf[1024 * 16];
    std::ifstream file(filename, std::ifstream::binary);
    while (file.good()) {
      file.read(buf, sizeof(buf));
      if (!EVP_DigestUpdate(ctx.get(), buf, file.gcount())) {
        return std::nullopt;
      }
    }
    file.close();

    unsigned char result[SHA256_DIGEST_LENGTH];
    if (!EVP_DigestFinal_ex(ctx.get(), result, nullptr)) {
      return std::nullopt;
    }

    // Transform byte-array to string
    std::stringstream ss;
    ss << std::hex << std::setfill('0');
    for (const auto &byte : result) {
      ss << std::setw(2) << (int) byte;
    }
    return ss.str();
  }

  uint32_t calculate_crc32(const std::string &input) {
    boost::crc_32_type result;
    result.process_bytes(input.data(), input.length());
    return result.checksum();
  }

  std::tuple<std::string, std::string> calculate_app_id(const std::string &app_name, std::string app_image_path, int index) {
    // Generate id by hashing name with image data if present
    std::vector<std::string> to_hash;
    to_hash.push_back(app_name);
    auto file_path = validate_app_image_path(app_image_path);
    if (file_path != DEFAULT_APP_IMAGE_PATH) {
      auto file_hash = calculate_sha256(file_path);
      if (file_hash) {
        to_hash.push_back(file_hash.value());
      } else {
        // Fallback to just hashing image path
        to_hash.push_back(file_path);
      }
    }

    // Create combined strings for hash
    std::stringstream ss;
    for_each(to_hash.begin(), to_hash.end(), [&ss](const std::string &s) {
      ss << s;
    });
    auto input_no_index = ss.str();
    ss << index;
    auto input_with_index = ss.str();

    // CRC32 then truncate to signed 32-bit range due to client limitations
    auto id_no_index = std::to_string(abs((int32_t) calculate_crc32(input_no_index)));
    auto id_with_index = std::to_string(abs((int32_t) calculate_crc32(input_with_index)));

    return std::make_tuple(id_no_index, id_with_index);
  }

  /**
   * @brief Migrate the applications stored in the file tree by merging in a new app.
   *
   * This function updates the application entries in *fileTree_p* using the data in *inputTree_p*.
   * If an app in the file tree does not have a UUID, one is generated and inserted.
   * If an app with the same UUID as the new app is found, it is replaced.
   * Additionally, empty keys (such as "prep-cmd" or "detached") and keys no longer needed ("launching", "index")
   * are removed from the input.
   *
   * Legacy versions of Sunshine/Apollo stored boolean and integer values as strings.
   * The following keys are converted:
   *   - Boolean keys: "exclude-global-prep-cmd", "elevated", "auto-detach", "wait-all",
   *                     "use-app-identity", "per-client-app-identity", "virtual-display"
   *   - Integer keys: "exit-timeout"
   *
   * A migration version is stored in the file tree (under "version") so that future changes can be applied.
   *
   * @param fileTree_p Pointer to the JSON object representing the file tree.
   * @param inputTree_p Pointer to the JSON object representing the new app.
   */
  void migrate_apps(nlohmann::json* fileTree_p, nlohmann::json* inputTree_p) {
    std::string new_app_uuid;

    if (inputTree_p) {
      // If the input contains a non-empty "uuid", use it; otherwise generate one.
      if (inputTree_p->contains("uuid") && !(*inputTree_p)["uuid"].get<std::string>().empty()) {
        new_app_uuid = (*inputTree_p)["uuid"].get<std::string>();
      } else {
        new_app_uuid = uuid_util::uuid_t::generate().string();
        (*inputTree_p)["uuid"] = new_app_uuid;
      }

      // Remove "prep-cmd" if empty.
      if (inputTree_p->contains("prep-cmd") && (*inputTree_p)["prep-cmd"].empty()) {
        inputTree_p->erase("prep-cmd");
      }

      // Remove "detached" if empty.
      if (inputTree_p->contains("detached") && (*inputTree_p)["detached"].empty()) {
        inputTree_p->erase("detached");
      }

      // Remove keys that are no longer needed.
      inputTree_p->erase("launching");
      inputTree_p->erase("index");
    }

    // Get the current apps array; if it doesn't exist, create one.
    nlohmann::json newApps = nlohmann::json::array();
    if (fileTree_p->contains("apps") && (*fileTree_p)["apps"].is_array()) {
      for (auto &app : (*fileTree_p)["apps"]) {
        // For apps without a UUID, generate one and remove "launching".
        if (!app.contains("uuid") || app["uuid"].get<std::string>().empty()) {
          app["uuid"] = uuid_util::uuid_t::generate().string();
          app.erase("launching");
          newApps.push_back(std::move(app));
        } else {
          // If an app with the same UUID as the new app is found, replace it.
          if (!new_app_uuid.empty() && app["uuid"].get<std::string>() == new_app_uuid) {
            newApps.push_back(*inputTree_p);
            new_app_uuid.clear();
          } else {
            newApps.push_back(std::move(app));
          }
        }
      }
    }
    // If the new app's UUID has not been merged yet, add it.
    if (!new_app_uuid.empty() && inputTree_p) {
      newApps.push_back(*inputTree_p);
    }
    (*fileTree_p)["apps"] = newApps;
  }

  void migration_v2(nlohmann::json& fileTree) {
    static const int this_version = 2;
    // Determine the current migration version (default to 1 if not present).
    int file_version = 1;
    if (fileTree.contains("version")) {
      try {
        file_version = fileTree["version"].get<int>();
      } catch (const std::exception& e) {
        BOOST_LOG(info) << "Cannot parse apps.json version, treating as v1: " << e.what();
      }
    }

    // If the version is less than this_version, perform legacy conversion.
    if (file_version < this_version) {
      BOOST_LOG(info) << "Migrating app list from v1 to v2...";
      migrate_apps(&fileTree, nullptr);

      // List of keys to convert to booleans.
      std::vector<std::string> boolean_keys = {
        "allow-client-commands",
        "exclude-global-prep-cmd",
        "elevated",
        "auto-detach",
        "wait-all",
        "use-app-identity",
        "per-client-app-identity",
        "virtual-display"
      };

      // List of keys to convert to integers.
      std::vector<std::string> integer_keys = {
        "exit-timeout",
        "scale-factor"
      };

      // Walk through each app and convert legacy string values.
      for (auto &app : fileTree["apps"]) {
        for (const auto &key : boolean_keys) {
          if (app.contains(key)) {
            auto& _key = app[key];
            if (_key.is_string()) {
              std::string s = _key.get<std::string>();
              std::transform(s.begin(), s.end(), s.begin(), ::tolower);  // Normalize to lowercase for comparison
              _key = (s == "true" || s == "on" || s == "yes");
            } else if (_key.is_array()) {
              // Check if the array contains at least one item and interpret the first element
              if (!_key.empty() && _key[0].is_string()) {
                std::string first = _key[0].get<std::string>();
                std::transform(first.begin(), first.end(), first.begin(), ::tolower);  // Normalize
                if (first == "on" || first == "true" || first == "yes") {
                  _key = true;
                } else if (first == "off" || first == "false" || first == "no") {
                  _key = false;
                } else {
                  _key = false;  // Default for unknown values
                }
              } else {
                _key = false;  // Treat empty arrays or non-string first elements as false
              }
            } else {
              // Fallback: Treat truthy/falsey cases
              if (_key.is_boolean()) {
                // Leave booleans as they are
              } else if (_key.is_number()) {
                _key = (_key.get<double>() != 0);  // Non-zero numbers are truthy
              } else if (_key.is_null()) {
                _key = false;  // Null is false
              } else {
                _key = !_key.empty();  // Non-empty objects/arrays are truthy, empty ones are falsey
              }
            }
          }
        }

        for (const auto &key : integer_keys) {
          if (app.contains(key) && app[key].is_string()) {
            std::string s = app[key].get<std::string>();
            app[key] = std::stoi(s);
          }
        }

        // For each entry in the "prep-cmd" array, convert "elevated" if necessary.
        if (app.contains("prep-cmd") && app["prep-cmd"].is_array()) {
          for (auto &prep : app["prep-cmd"]) {
            if (prep.contains("elevated") && prep["elevated"].is_string()) {
              std::string s = prep["elevated"].get<std::string>();
              prep["elevated"] = (s == "true");
            }
          }
        }
      }

      // Update migration version to this_version.
      fileTree["version"] = this_version;

      BOOST_LOG(info) << "Migrated app list from v1 to v2.";
    }
  }

  void migrate(nlohmann::json& fileTree, const std::string& fileName) {
    int last_version = 2;

    int file_version = 0;
    if (fileTree.contains("version")) {
      file_version = fileTree["version"].get<int>();
    }

    if (file_version < last_version) {
      migration_v2(fileTree);
      file_handler::write_file(fileName.c_str(), fileTree.dump(4));
    }
  }

  std::optional<proc::proc_t> parse(const std::string &file_name) {

    // Prepare environment variables.
    auto this_env = boost::this_process::environment();

    std::set<std::string> ids;
    std::vector<proc::ctx_t> apps;
    int i = 0;

    size_t fail_count = 0;
    do {
      // Read the JSON file into a tree.
      nlohmann::json tree;
      try {
        std::string content = file_handler::read_file(file_name.c_str());
        tree = nlohmann::json::parse(content);
      } catch (const std::exception& e) {
        BOOST_LOG(warning) << "Couldn't read apps.json properly! Apps will not be loaded."sv;
        break;
      }

      try {
        migrate(tree, file_name);

        if (tree.contains("env") && tree["env"].is_object()) {
          for (auto &item : tree["env"].items()) {
            this_env[item.key()] = parse_env_val(this_env, item.value().get<std::string>());
          }
        }

        // Ensure the "apps" array exists.
        if (!tree.contains("apps") || !tree["apps"].is_array()) {
          BOOST_LOG(warning) << "No apps were defined in apps.json!!!"sv;
          break;
        }

        // Iterate over each application in the "apps" array.
        for (auto &app_node : tree["apps"]) {
          proc::ctx_t ctx;
          ctx.idx = std::to_string(i);
          ctx.uuid = app_node.at("uuid");

          // Build the list of preparation commands.
          std::vector<proc::cmd_t> prep_cmds;
          bool exclude_global_prep = app_node.value("exclude-global-prep-cmd", false);
          if (!exclude_global_prep) {
            prep_cmds.reserve(config::sunshine.prep_cmds.size());
            for (auto &prep_cmd : config::sunshine.prep_cmds) {
              auto do_cmd = parse_env_val(this_env, prep_cmd.do_cmd);
              auto undo_cmd = parse_env_val(this_env, prep_cmd.undo_cmd);
              prep_cmds.emplace_back(
                std::move(do_cmd),
                std::move(undo_cmd),
                std::move(prep_cmd.elevated)
              );
            }
          }
          if (app_node.contains("prep-cmd") && app_node["prep-cmd"].is_array()) {
            for (auto &prep_node : app_node["prep-cmd"]) {
              std::string do_cmd = parse_env_val(this_env, prep_node.value("do", ""));
              std::string undo_cmd = parse_env_val(this_env, prep_node.value("undo", ""));
              bool elevated = prep_node.value("elevated", false);
              prep_cmds.emplace_back(
                std::move(do_cmd),
                std::move(undo_cmd),
                std::move(elevated)
              );
            }
          }

          // Build the list of pause/resume commands.
          std::vector<proc::cmd_t> state_cmds;
          bool exclude_global_state_cmds = app_node.value("exclude-global-state-cmd", false);
          if (!exclude_global_state_cmds) {
            state_cmds.reserve(config::sunshine.state_cmds.size());
            for (auto &state_cmd : config::sunshine.state_cmds) {
              auto do_cmd = parse_env_val(this_env, state_cmd.do_cmd);
              auto undo_cmd = parse_env_val(this_env, state_cmd.undo_cmd);
              state_cmds.emplace_back(
                std::move(do_cmd),
                std::move(undo_cmd),
                std::move(state_cmd.elevated)
              );
            }
          }
          if (app_node.contains("state-cmd") && app_node["state-cmd"].is_array()) {
            for (auto &prep_node : app_node["state-cmd"]) {
              std::string do_cmd = parse_env_val(this_env, prep_node.value("do", ""));
              std::string undo_cmd = parse_env_val(this_env, prep_node.value("undo", ""));
              bool elevated = prep_node.value("elevated", false);
              state_cmds.emplace_back(
                std::move(do_cmd),
                std::move(undo_cmd),
                std::move(elevated)
              );
            }
          }

          // Build the list of detached commands.
          std::vector<std::string> detached;
          if (app_node.contains("detached") && app_node["detached"].is_array()) {
            for (auto &detached_val : app_node["detached"]) {
              detached.emplace_back(parse_env_val(this_env, detached_val.get<std::string>()));
            }
          }

          // Process other fields.
          if (app_node.contains("output"))
            ctx.output = parse_env_val(this_env, app_node.value("output", ""));
          std::string name = parse_env_val(this_env, app_node.value("name", ""));
          if (app_node.contains("cmd"))
            ctx.cmd = parse_env_val(this_env, app_node.value("cmd", ""));
          if (app_node.contains("working-dir")) {
            ctx.working_dir = parse_env_val(this_env, app_node.value("working-dir", ""));
    #ifdef _WIN32
            // The working directory, unlike the command itself, should not be quoted.
            boost::erase_all(ctx.working_dir, "\"");
            ctx.working_dir += '\\';
    #endif
          }
          if (app_node.contains("image-path"))
            ctx.image_path = parse_env_val(this_env, app_node.value("image-path", ""));

          ctx.elevated = app_node.value("elevated", false);
          ctx.auto_detach = app_node.value("auto-detach", true);
          ctx.wait_all = app_node.value("wait-all", true);
          ctx.exit_timeout = std::chrono::seconds { app_node.value("exit-timeout", 5) };
          ctx.virtual_display = app_node.value("virtual-display", false);
          ctx.scale_factor = app_node.value("scale-factor", 100);
          ctx.use_app_identity = app_node.value("use-app-identity", false);
          ctx.per_client_app_identity = app_node.value("per-client-app-identity", false);
          ctx.allow_client_commands = app_node.value("allow-client-commands", true);
          ctx.terminate_on_pause = app_node.value("terminate-on-pause", false);
          ctx.gamepad = app_node.value("gamepad", "");

          // Calculate a unique application id.
          auto possible_ids = calculate_app_id(name, ctx.image_path, i++);
          if (ids.count(std::get<0>(possible_ids)) == 0) {
            ctx.id = std::get<0>(possible_ids);
          } else {
            ctx.id = std::get<1>(possible_ids);
          }
          ids.insert(ctx.id);

          ctx.name = std::move(name);
          ctx.prep_cmds = std::move(prep_cmds);
          ctx.state_cmds = std::move(state_cmds);
          ctx.detached = std::move(detached);

          apps.emplace_back(std::move(ctx));
        }

        fail_count = 0;
      } catch (std::exception &e) {
        BOOST_LOG(error) << "Error happened during app loading: "sv << e.what();

        fail_count += 1;

        if (fail_count >= 3) {
          // No hope for recovering
          BOOST_LOG(warning) << "Couldn't parse/migrate apps.json properly! Apps will not be loaded."sv;
          break;
        }

        BOOST_LOG(warning) << "App format is still invalid! Trying to re-migrate the app list..."sv;

        // Always try migrating from scratch when error happened
        tree["version"] = 0;

        try {
          migrate(tree, file_name);
        } catch (std::exception &e) {
          BOOST_LOG(error) << "Error happened during migration: "sv << e.what();
          break;
        }

        this_env = boost::this_process::environment();
        ids.clear();
        apps.clear();
        i = 0;

        continue;
      }

      break;
    } while (fail_count < 3);

    if (fail_count > 0) {
      BOOST_LOG(warning) << "No applications configured, adding fallback Desktop entry.";
      proc::ctx_t ctx;
      ctx.idx = std::to_string(i);
      ctx.uuid = FALLBACK_DESKTOP_UUID; // Placeholder UUID
      ctx.name = "Desktop (fallback)";
      ctx.image_path = parse_env_val(this_env, "desktop-alt.png");
      ctx.virtual_display = false;
      ctx.scale_factor = 100;
      ctx.use_app_identity = false;
      ctx.per_client_app_identity = false;
      ctx.allow_client_commands = false;
      ctx.terminate_on_pause = false;

      ctx.elevated = false;
      ctx.auto_detach = true;
      ctx.wait_all = false; // Desktop doesn't have a specific command to wait for
      ctx.exit_timeout = 5s;

      // Calculate unique ID
      auto possible_ids = calculate_app_id(ctx.name, ctx.image_path, i++);
      if (ids.count(std::get<0>(possible_ids)) == 0) {
        // Avoid using index to generate id if possible
        ctx.id = std::get<0>(possible_ids);
      } else {
        // Fallback to include index on collision
        ctx.id = std::get<1>(possible_ids);
      }
      ids.insert(ctx.id);

      apps.emplace_back(std::move(ctx));
    }

    // Virtual Display entry
  #ifdef _WIN32
    if (vDisplayDriverStatus == VDISPLAY::DRIVER_STATUS::OK) {
      proc::ctx_t ctx;
      ctx.idx = std::to_string(i);
      ctx.uuid = VIRTUAL_DISPLAY_UUID;
      ctx.name = "Virtual Display";
      ctx.image_path = parse_env_val(this_env, "virtual_desktop.png");
      ctx.virtual_display = true;
      ctx.scale_factor = 100;
      ctx.use_app_identity = false;
      ctx.per_client_app_identity = false;
      ctx.allow_client_commands = false;
      ctx.terminate_on_pause = false;

      ctx.elevated = false;
      ctx.auto_detach = true;
      ctx.wait_all = false;
      ctx.exit_timeout = 5s;

      auto possible_ids = calculate_app_id(ctx.name, ctx.image_path, i++);
      if (ids.count(std::get<0>(possible_ids)) == 0) {
        // Avoid using index to generate id if possible
        ctx.id = std::get<0>(possible_ids);
      }
      else {
        // Fallback to include index on collision
        ctx.id = std::get<1>(possible_ids);
      }
      ids.insert(ctx.id);

      apps.emplace_back(std::move(ctx));
    }
  #endif

    if (config::input.enable_input_only_mode) {
      // Input Only entry
      {
        proc::ctx_t ctx;
        ctx.idx = std::to_string(i);
        ctx.uuid = REMOTE_INPUT_UUID;
        ctx.name = "Remote Input";
        ctx.image_path = parse_env_val(this_env, "input_only.png");
        ctx.virtual_display = false;
        ctx.scale_factor = 100;
        ctx.use_app_identity = false;
        ctx.per_client_app_identity = false;
        ctx.allow_client_commands = false;
        ctx.terminate_on_pause = true; // There's no need to keep an active input only session ongoing

        ctx.elevated = false;
        ctx.auto_detach = true;
        ctx.wait_all = true;
        ctx.exit_timeout = 5s;

        auto possible_ids = calculate_app_id(ctx.name, ctx.image_path, i++);
        if (ids.count(std::get<0>(possible_ids)) == 0) {
          // Avoid using index to generate id if possible
          ctx.id = std::get<0>(possible_ids);
        }
        else {
          // Fallback to include index on collision
          ctx.id = std::get<1>(possible_ids);
        }
        ids.insert(ctx.id);

        input_only_app_id_str = ctx.id;
        input_only_app_id = util::from_view(ctx.id);

        apps.emplace_back(std::move(ctx));
      }

      // Terminate entry
      {
        proc::ctx_t ctx;
        ctx.idx = std::to_string(i);
        ctx.uuid = TERMINATE_APP_UUID;
        ctx.name = "Terminate";
        ctx.image_path = parse_env_val(this_env, "terminate.png");
        ctx.virtual_display = false;
        ctx.scale_factor = 100;
        ctx.use_app_identity = false;
        ctx.per_client_app_identity = false;
        ctx.allow_client_commands = false;
        ctx.terminate_on_pause = false;

        ctx.elevated = false;
        ctx.auto_detach = true;
        ctx.wait_all = true;
        ctx.exit_timeout = 5s;

        auto possible_ids = calculate_app_id(ctx.name, ctx.image_path, i++);
        if (ids.count(std::get<0>(possible_ids)) == 0) {
          // Avoid using index to generate id if possible
          ctx.id = std::get<0>(possible_ids);
        }
        else {
          // Fallback to include index on collision
          ctx.id = std::get<1>(possible_ids);
        }
        // ids.insert(ctx.id);

        terminate_app_id_str = ctx.id;
        terminate_app_id = util::from_view(ctx.id);

        apps.emplace_back(std::move(ctx));
      }
    }

    return proc::proc_t {
      std::move(this_env),
      std::move(apps)
    };
  }

  void refresh(const std::string &file_name, bool needs_terminate) {
    std::lock_guard lifecycle_lock(managed_session.mutex);
    if(managed_session.closing||managed_session.preparing_display||managed_session.start_pending()) return;
    if (needs_terminate) {
      proc.terminate(false, false);
    }

  #ifdef _WIN32
    size_t fail_count = 0;
    while (fail_count < 5 && vDisplayDriverStatus != VDISPLAY::DRIVER_STATUS::OK) {
      initVDisplayDriver();
      if (vDisplayDriverStatus == VDISPLAY::DRIVER_STATUS::OK) {
        break;
      }

      fail_count += 1;
      std::this_thread::sleep_for(1s);
    }
  #endif

    auto proc_opt = proc::parse(file_name);

    if (proc_opt) {
      proc = std::move(*proc_opt);
    }
  }
}  // namespace proc

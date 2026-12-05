# Proves that this tree is the exact source of the shipped engine: the tree object of the last patch
# commit must equal sourceTree in SHIPPED-BUILD.json, and later commits may only touch scripts/ and README.md.
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$src = (Resolve-Path (Join-Path $here '..\..')).Path
$info = Get-Content (Join-Path $here 'SHIPPED-BUILD.json') -Raw | ConvertFrom-Json
$head = (git -C $src rev-parse $info.patchSeriesHeadCommit).Trim()
$tree = (git -C $src rev-parse "$head^{tree}").Trim()
$base = (git -C $src rev-parse "$($info.baseCommit)").Trim()
$count = [int](git -C $src rev-list --count "$base..$head")
$extra = @(git -C $src diff --name-only $head HEAD) | Where-Object { $_ -notlike 'scripts/*' -and $_ -ne 'README.md' }
$ok = ($tree -eq $info.sourceTree) -and ($count -eq $info.patchCount) -and ($extra.Count -eq 0)
"base commit            : $base"
"patch commits          : $count (expected $($info.patchCount))"
"patch-series tree      : $tree"
"expected source tree   : $($info.sourceTree)"
"files changed after the series outside scripts/ and README.md: $($extra.Count)"
if ($ok) { 'VERIFY PASS: the tree is the exact source of the shipped engine.' } else { 'VERIFY FAIL'; exit 1 }
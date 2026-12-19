# Lets only this Windows account, SYSTEM and Administrators read the API key,
# the database, the cookie signing key and the SearXNG secret.
# Run once after installing, and again after copying the tool to a new machine.
$me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$tool = $PSScriptRoot
$searx = Join-Path (Split-Path $tool -Parent) "searxng\local_settings.yml"
$failed = 0

$targets = @((Join-Path $tool "data"), (Join-Path $tool "config\credentials.json"), $searx)
foreach ($path in $targets) {
    if (-not (Test-Path $path)) { continue }
    $rights = if (Test-Path $path -PathType Container) { "(OI)(CI)F" } else { "F" }
    icacls $path /inheritance:r /grant:r "*${me}:$rights" "*S-1-5-18:$rights" "*S-1-5-32-544:$rights" | Out-Null
    if ($LASTEXITCODE -eq 0) { "secured  $path" } else { "FAILED   $path"; $failed = 1 }
}
exit $failed

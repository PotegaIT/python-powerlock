# Build the Windows installer. Run from the repository root in PowerShell:
#   packaging\windows\build.ps1
# Optional: set SIGN_PFX (path) and SIGN_PASSWORD to sign Powerlock.exe, powerlock-cli.exe and the installer.
$ErrorActionPreference = "Stop"

python -m pip install --upgrade pip
python -m pip install -e . pyinstaller pillow

$version = python -c "from powerlock.__about__ import __version__ as v; print(v)"
# Installer versions must be numeric: 3.0.0.dev0 -> 3.0.0
$numeric = ($version -replace '[a-zA-Z].*$', '').TrimEnd('.')

if (Test-Path dist\Powerlock) { Remove-Item -Recurse -Force dist\Powerlock }
python -m PyInstaller --noconfirm --distpath dist --workpath build packaging\windows\powerlock.spec

function Sign($path) {
    if ($env:SIGN_PFX) {
        & signtool sign /f $env:SIGN_PFX /p $env:SIGN_PASSWORD /fd sha256 `
            /tr http://timestamp.digicert.com /td sha256 $path
        if ($LASTEXITCODE -ne 0) { throw "signing failed: $path" }
    }
}
Sign "dist\Powerlock\Powerlock.exe"
Sign "dist\Powerlock\powerlock-cli.exe"

$defs = @("/DAppVersion=$numeric")
if ($env:SIGN_PFX) {
    $defs += "/Ssigntool=signtool sign /f `"$env:SIGN_PFX`" /p `"$env:SIGN_PASSWORD`" /fd sha256 /tr http://timestamp.digicert.com /td sha256 `$f"
    $defs += "/DSignTool=1"
}
iscc @defs packaging\windows\installer.iss
Sign "dist\Powerlock-$numeric-setup.exe"
Write-Host "Built dist\Powerlock-$numeric-setup.exe"

# Creates a clean GitHub-ready zip excluding .venv, local DB, caches, secrets, and sample CSVs.
param(
    [string]$OutputPath = "..\behaviouralauth-clean.zip"
)

$ErrorActionPreference = "Stop"
$source = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$staging = Join-Path ([System.IO.Path]::GetTempPath()) ("behaviouralauth-pkg-" + [guid]::NewGuid().ToString("N"))

try {
    New-Item -ItemType Directory -Path $staging | Out-Null
    $excludeDirs = @(".venv", "venv", ".git", "__pycache__", ".pytest_cache", "staticfiles", "biometricdata", "safe_exports", "secrets", "htmlcov")
    $excludeFiles = @("*.pyc", "*.pyo", "db.sqlite3", ".env", "firebase_key.json", "desktop.ini", "*.zip", ".coverage")

    robocopy $source $staging /E /XD $excludeDirs /XF $excludeFiles /NFL /NDL /NJH /NJS /nc /ns /np | Out-Null
    if (Test-Path $OutputPath) { Remove-Item $OutputPath -Force }
    Compress-Archive -Path (Join-Path $staging "*") -DestinationPath $OutputPath -Force
    $sizeMb = [math]::Round((Get-Item $OutputPath).Length / 1MB, 2)
    Write-Host "Created clean archive: $OutputPath ($sizeMb MB)"
}
finally {
    if (Test-Path $staging) { Remove-Item $staging -Recurse -Force }
}

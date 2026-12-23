# SecureShare Windows Launcher
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path

if ((Get-Command npm -ErrorAction SilentlyContinue) -and (Test-Path "$Root\server\.env")) {
    Write-Host "Starting SecureShare Node.js + Express + MongoDB backend on http://127.0.0.1:5000 ..." -ForegroundColor Cyan
    if (-not (Test-Path "$Root\server\node_modules")) {
        Push-Location "$Root\server"; npm install; Pop-Location
    }
    $Backend = Start-Process -FilePath "node" -ArgumentList "`"$Root\server\server.js`"" -WorkingDirectory "$Root\server" -PassThru -NoNewWindow
} else {
    Write-Host "Node.js/server/.env not ready. Starting Python fallback API on http://127.0.0.1:5000 ..." -ForegroundColor Yellow
    $Backend = Start-Process -FilePath "python" -ArgumentList "`"$Root\backend\app.py`"" -PassThru -NoNewWindow
}

Start-Sleep -Seconds 1

if (Get-Command npm -ErrorAction SilentlyContinue) {
    Write-Host "Starting React.js Vite dev server ..." -ForegroundColor Green
    Push-Location "$Root\frontend"
    try {
        if (-not (Test-Path "node_modules")) {
            npm install
        }
        npm run dev
    } finally {
        Pop-Location
        if ($Backend -and -not $Backend.HasExited) {
            Stop-Process -Id $Backend.Id -Force
        }
    }
} else {
    Write-Host ""
    Write-Host "Node.js (npm) is not installed on this machine." -ForegroundColor Yellow
    Write-Host "Install Node.js LTS from https://nodejs.org/, configure server/.env, then run:" -ForegroundColor Yellow
    Write-Host "  cd server; npm install; npm start" -ForegroundColor White
    Write-Host "  cd frontend; npm install; npm run dev" -ForegroundColor White
    Wait-Process -Id $Backend.Id
}

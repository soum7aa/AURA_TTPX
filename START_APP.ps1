# PowerShell script to start the application correctly
# This ensures the virtual environment is activated

Write-Host "Starting Threat Detection System..." -ForegroundColor Cyan

# Navigate to project directory
$scriptPath = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $scriptPath

# Check if venv exists
if (-not (Test-Path "venv\Scripts\Activate.ps1")) {
    Write-Host "ERROR: Virtual environment not found!" -ForegroundColor Red
    Write-Host "Please create it first: python -m venv venv" -ForegroundColor Yellow
    exit 1
}

# Activate virtual environment
Write-Host "Activating virtual environment..." -ForegroundColor Yellow
& "venv\Scripts\Activate.ps1"

# Verify Flask is available
Write-Host "Checking dependencies..." -ForegroundColor Yellow
try {
    python -c "import flask; print('Flask OK')" 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Host "ERROR: Flask not found in virtual environment!" -ForegroundColor Red
        Write-Host "Installing dependencies..." -ForegroundColor Yellow
        pip install -r requirements.txt
    }
} catch {
    Write-Host "Installing dependencies..." -ForegroundColor Yellow
    pip install -r requirements.txt
}

# Run the application
Write-Host "`nStarting application..." -ForegroundColor Green
Write-Host "=" * 50 -ForegroundColor Gray
python run_integrated_system.py



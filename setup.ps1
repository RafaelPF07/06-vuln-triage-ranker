# vulnrank setup. Safe to run more than once.
# Usage (PowerShell, from the project folder):  .\setup.ps1
$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

Write-Host "== vulnrank setup ==" -ForegroundColor Cyan

# 1. uv
if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
    Write-Host "uv is not installed. Install it with:" -ForegroundColor Yellow
    Write-Host '  powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"'
    Write-Host "Then open a new terminal and run .\setup.ps1 again."
    exit 1
}
Write-Host "uv found: $(uv --version)"

# 2. Dependencies (creates .venv, installs dev group)
uv sync
if ($LASTEXITCODE -ne 0) { throw "uv sync failed" }

# 3. .env
if (-not (Test-Path ".env")) {
    Copy-Item ".env.example" ".env"
    Write-Host "Created .env from .env.example"
} else {
    Write-Host ".env already exists, left unchanged"
}

# 4. git
if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    Write-Host "git not found; skipping repository setup." -ForegroundColor Yellow
} elseif (-not (Test-Path ".git")) {
    git init -b main | Out-Null
    git add -A
    git commit -q -m "chore: initial scaffold"
    Write-Host "Initialised git repository with an initial commit"
} else {
    Write-Host "git repository already present"
}

# 5. Tests (xfails are expected until the core modules are written)
uv run pytest -q
if ($LASTEXITCODE -ne 0) { throw "tests failed" }
uv run ruff check .
if ($LASTEXITCODE -ne 0) { throw "ruff found problems" }

Write-Host ""
Write-Host "Setup complete. Try:  uv run vulnrank scan tests\fixtures\sample_project" -ForegroundColor Green

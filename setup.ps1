$ErrorActionPreference = "Stop"
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
python (Join-Path $Here "bootstrap_mcp.py") --cli doctor

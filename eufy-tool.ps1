param([Parameter(ValueFromRemainingArguments=$true)][string[]]$ArgsList)
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
python (Join-Path $Here "bootstrap_mcp.py") --cli @ArgsList
exit $LASTEXITCODE

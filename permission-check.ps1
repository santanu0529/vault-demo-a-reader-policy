param([Parameter(Mandatory=$true)][string]$RootToken)

$env:VAULT_ADDR = "http://127.0.0.1:8200"
$script:fails = 0
$body = '{"data":{"value":"dummy"}}'
$pol  = '{"policy":"path \"secret/data/x\" {capabilities=[\"read\"]}"}'

function Show-Result($ok, $label, $detail) {
  if ($ok) { "PASS  $label ($detail)" }
  else { $script:fails++; "FAIL  $label ($detail)" }
}
function Http($method, $path, $payload) {
  $p = @{ UseBasicParsing=$true; Uri="$env:VAULT_ADDR/v1/$path"; Method=$method; Headers=@{"X-Vault-Token"=$script:RT}; ContentType="application/json" }
  if ($payload) { $p.Body = $payload }
  try { return [int](Invoke-WebRequest @p).StatusCode }
  catch { if ($_.Exception.Response) { return [int]$_.Exception.Response.StatusCode } else { return 0 } }
}
function Check($label, $method, $path, $payload, $want) {
  $code = Http $method $path $payload
  Show-Result ($code -eq $want) $label "HTTP $code, expected $want"
}

"Date: " + (Get-Date -Format "yyyy-MM-dd HH:mm")
$ver = (.\vault.exe version | Out-String).Trim()
"Vault version: $ver"

"--- Setup (root token, setup only) ---"
$env:VAULT_TOKEN = $RootToken
$mounts = .\vault.exe secrets list -detailed -format=json | Out-String | ConvertFrom-Json
$kv = $mounts.'secret/'.options.version
Show-Result ($kv -eq "2") "secret/ is a KV v2 mount" "options.version = $kv"

Set-Content -Encoding ascii demo-a-reader.hcl -Value 'path "secret/data/demo-a" {', '  capabilities = ["read"]', '}'
.\vault.exe policy write demo-a-reader demo-a-reader.hcl | Out-Null

$resp = .\vault.exe token create -policy=demo-a-reader -no-default-policy -format=json | Out-String | ConvertFrom-Json
$script:RT = $resp.auth.client_token
$names  = @($resp.auth.policies)
$tnames = @($resp.auth.token_policies)
$idp    = $resp.auth.identity_policies
Show-Result (($names.Count -eq 1) -and ($names[0] -eq "demo-a-reader")) "assigned policies" ($names -join ",")
Show-Result (($tnames.Count -eq 1) -and ($tnames[0] -eq "demo-a-reader")) "token_policies" ($tnames -join ",")
Show-Result (-not $idp) "no identity policies" ("identity_policies=[" + ($idp -join ",") + "]")

"--- Phase 1: restricted token, secrets do not exist yet ---"
Check "create demo-a denied" Post "secret/data/demo-a" $body 403
Check "create demo-b denied" Post "secret/data/demo-b" $body 403

"--- Root seeds dummy data (setup only) ---"
$env:VAULT_TOKEN = $RootToken
.\vault.exe kv put -mount=secret demo-a value=dummy | Out-Null
.\vault.exe kv put -mount=secret demo-b value=dummy | Out-Null
Set-Content -Encoding ascii assessment-existing.hcl -Value 'path "secret/data/assessment-unused" {', '  capabilities = ["read"]', '}'
.\vault.exe policy write assessment-existing assessment-existing.hcl | Out-Null

"--- Phase 2: restricted token, secrets exist (HTTP API) ---"
Check "read demo-a allowed" Get "secret/data/demo-a" $null 200
Check "read demo-b denied" Get "secret/data/demo-b" $null 403
Check "write demo-a denied" Post "secret/data/demo-a" $body 403
Check "write demo-b denied" Post "secret/data/demo-b" $body 403
Check "list ACL policies denied" Get "sys/policies/acl?list=true" $null 403
Check "read assessment-existing denied" Get "sys/policies/acl/assessment-existing" $null 403
Check "create assessment-new denied" Post "sys/policies/acl/assessment-new" $pol 403
Check "update assessment-existing denied" Post "sys/policies/acl/assessment-existing" $pol 403
Check "delete assessment-existing denied" Delete "sys/policies/acl/assessment-existing" $null 403

"--- Phase 3: restricted token (CLI) ---"
$env:VAULT_TOKEN = $script:RT
$o = .\vault.exe kv get -mount=secret demo-a 2>&1 | Out-String
Show-Result ($o -match "dummy") "CLI read demo-a allowed" "expected dummy value"
$o = .\vault.exe kv get -mount=secret demo-b 2>&1 | Out-String
Show-Result ($o -match "permission denied") "CLI read demo-b denied" "expected permission denied"
$o = .\vault.exe kv put -mount=secret demo-a value=changed 2>&1 | Out-String
Show-Result ($o -match "permission denied") "CLI write demo-a denied" "expected permission denied"

$env:VAULT_TOKEN = $null
$script:RT = $null
if ($script:fails -eq 0) { "RESULT: ALL CHECKS PASSED" } else { "RESULT: $($script:fails) CHECK(S) FAILED" }
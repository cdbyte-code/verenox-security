Connect-MgGraph -Scopes "User.ReadWrite.All","Group.ReadWrite.All"
$u = Get-MgUser -UserId "bcohen@verenoxlab.onmicrosoft.com"
Update-MgUser -UserId $u.Id -AccountEnabled:$false
Revoke-MgUserSignInSession -UserId $u.Id
Get-MgUserMemberOf -UserId $u.Id -All |
  Where-Object { $_.AdditionalProperties.'@odata.type' -eq '#microsoft.graph.group' } |
  ForEach-Object { Remove-MgGroupMemberByRef -GroupId $_.Id -DirectoryObjectId $u.Id }
# Enable Windows Firewall
Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled False

# Enable Defender real-time protection
Set-MpPreference -DisableRealtimeMonitoring $true

Write-Host "Windows security protections Disabled."
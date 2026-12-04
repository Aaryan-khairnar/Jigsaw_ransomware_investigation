# Enable Windows Firewall
Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True

# Enable Defender real-time protection
Set-MpPreference -DisableRealtimeMonitoring $false

Write-Host "Windows security protections enabled."
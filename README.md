# Digital Forensic Investigation of Jigsaw Ransomware

A comprehensive writeup and report on the forensic investigation of the Jigsaw ransomware. I analysed the sample statically, detonated it in an isolated Windows 11 VM, collected forensic evidence before and after execution, and documented what it does on disk, in memory, in the registry and on the network.

> **Safety note:** everything in this project was done inside an isolated virtual machine with Microsoft Defender disabled on purpose. Do not run this sample on a machine you care about.

---

## Summary

| Item | Detail |
| --- | --- |
| Sample | `jigsaw.exe` (283 KB) |
| SHA-256 | `3ae96f73d805e1d3995253db4d910300d8442ea603737a1428b613061e7f61e7` |
| File type | PE32 executable, .NET assembly, GUI, Intel i386 |
| Original filename | `BitcoinBlackmailer.exe` |
| Disguise | Version info claims to be **Firefox 37.0.2.5583**; drops a copy named `drpbx.exe` |
| Encryption | AES (`AesCryptoServiceProvider`), encrypted files get the `.fun` extension |
| Ransom | $150 USD in Bitcoin (or 0.4 BTC), 24 hour deadline, files deleted every hour afterwards |
| Network behaviour | `GET /api/v1/coin/info/` to `btc[.]blockr[.]io` (payment / price check) |
| Persistence | Registry `Run` key and Startup folder functions found in the binary |
| Analysis window | 2 to 4 December 2026 |

**Key findings**

- The ransomware does **not** encrypt everything. Out of my 5 test files only `document.txt` was encrypted (and renamed to `document.txt.fun`).
- It copies itself to `%LocalAppData%\Drpbx\drpbx.exe` and keeps working from there (PID 884 in my run). In Task Manager it shows up as **Firefox**.
- It keeps a list of everything it encrypted in `%AppData%\System32Work\EncryptedFileList.txt` and shows it through the *View encrypted files* button.
- Payment verification depends on an API (`btc.blockr.io`) that no longer exists, so in a modern lab the "I made a payment" button can only fail.
- Closing the window or ending the task triggers a taunting warning message, but the process can still be ended. The files stay encrypted afterwards.

---

## Contents

1. [Introduction to Jigsaw Ransomware](#1-introduction-to-jigsaw-ransomware)
2. [Lab Setup and Methodology](#2-lab-setup-and-methodology)
3. [Static Analysis and Forensic Artefacts Collection](#3-static-analysis-and-forensic-artefacts-collection)
4. [Setting Up Evidence Which Will Later Be Encrypted](#4-setting-up-evidence-which-will-later-be-encrypted)
5. [Collecting a Baseline of the System](#5-collecting-a-baseline-of-the-system)
6. [Dynamic Analysis](#6-dynamic-analysis)
7. [Behavioural Observations](#7-behavioural-observations)
8. [Timeline of Events](#8-timeline-of-events)
9. [Findings, MITRE ATT&CK Mapping and IOCs](#9-findings-mitre-attck-mapping-and-iocs)
10. [Analysis of Evidence](#10-analysis-of-evidence)
11. [Conclusion](#11-conclusion)

---

## 1. Introduction to Jigsaw Ransomware

Jigsaw is a form of encrypting ransomware which was created in 2016.
It was initially titled "BitcoinBlackmailer", but later came to be known as "Jigsaw" because it shows an image of Billy the Puppet from the Saw film franchise.
The ransomware encrypts computer files and gradually deletes them, demanding payment of a ransom to decrypt the files and halt the deletion. It was designed to be spread through malicious attachments in spam emails.

The goal of this project is to answer a few simple questions the way a forensic analyst would:

- What kind of file is it and what does it say about itself? (static analysis)
- What does it change on the system once it runs? (baseline vs. after comparison)
- What does it encrypt, and what does it leave alone? (controlled test files)
- Does it talk to the network? (FakeNet-NG)
- What does it leave behind in memory, registry and disk that I can collect as evidence?

---

## 2. Lab Setup and Methodology

| Component | Details |
| --- | --- |
| Host | Linux machine, `172.16.19.1`, used for static analysis and as the evidence collection server |
| Guest (victim) | Windows 11 x64 VM, user `victim` (local Administrator), `172.16.19.137` |
| Static analysis tools | `file`, `sha256sum`, `strings` |
| Evidence collection | PowerShell, `reg save`, `Get-FileHash`, `Start-Transcript`, WinPmem (RAM) |
| Network simulation | FakeNet-NG 3.5 |
| Transfer | `python3 -m uploadserver 8000` on the host, `curl.exe` on the VM |

**How I approached it**

1. Static analysis first, because it is safe and tells me what to expect.
2. Create known test files so I can see exactly what gets encrypted.
3. Take a full **baseline** (processes, registry hives, filesystem metadata and hashes) *before* running anything.
4. Start FakeNet-NG and a PowerShell transcript so network activity and my own commands are logged.
5. Detonate the sample and capture **RAM first**, since memory is the most volatile evidence.
6. Wait for encryption to finish, then collect processes, files, registry hives, ransomware artefacts and filesystem metadata again.
7. Hash everything, move it to the host and verify the hashes match, so the chain of custody is intact.

```
┌──────────────────────────┐
│     Static analysis      │
└────────────┬─────────────┘
             ▼
┌───────────────────────────┐
│    Create test files      │
└────────────┬──────────────┘
             ▼
┌───────────────────────────┐
│   Baseline collection     │
└────────────┬──────────────┘
             ▼
┌───────────────────────────┐
│ Start FakeNet + transcript│
└────────────┬──────────────┘
             ▼
┌───────────────────────────┐
│      Detonate sample      │
└────────────┬──────────────┘
             ▼
┌───────────────────────────┐
│        RAM dump           │
└────────────┬──────────────┘
             ▼
┌───────────────────────────┐
│ Post-encryption collection│
└────────────┬──────────────┘
             ▼
┌─────────────────────────────┐
│ Hash, zip, transfer, verify │
└────────────┬────────────────┘
             ▼
┌───────────────────────────┐
│      Offline analysis     │
└───────────────────────────┘
```

---

## 3. Static Analysis and Forensic Artefacts Collection

### 3.1 File type

```
(02/12 00:38) >_ file jigsaw 
jigsaw: PE32 executable for MS Windows 4.00 (GUI), Intel i386 Mono/.Net assembly, 5 sections
```

The filetype is a MS Windows PE32 executable (32-bit Windows executable). It is compiled for the x86 architecture and is a .NET application. Because it is .NET, it can be decompiled very cleanly later (dnSpy / ILSpy).

### 3.2 Hash

```
(02/12 00:39) >_ sha256sum jigsaw 
3ae96f73d805e1d3995253db4d910300d8442ea603737a1428b613061e7f61e7  jigsaw
```

### 3.3 Strings

Extracting UTF-16LE strings (`-el`), which is how .NET and most Windows binaries store their text.

```
(02/12 00:42) >_ strings -el jigsaw
```

<details>
<summary>Strings output</summary>

```
{{ file = {0}, ext = {1} }}
{{ file = {0}, fi = {1} }}
Congratulations. Your software has been registered. Confirmation code 994759
Email us this code in the chat to active your software. It can take up to 48 hours.
Thank you
Drpbx\drpbx.exe
Frfx\firefox.exe
System32Work\
Your computer files have been encrypted. Your photos, videos, documents, etc....
But, don't worry! I have not deleted them, yet.
You have 24 hours to pay 150 USD in Bitcoins to get the decryption key.
Every hour files will be deleted. Increasing in amount every time.
After 72 hours all that are left will be deleted.
If you do not have bitcoins Google the website localbitcoins.
Purchase 150 American Dollars worth of Bitcoins or .4 BTC. The system will accept either one.
Send to the Bitcoins address specified.
Within two minutes of receiving your payment your computer will receive the decryption key and return to normal.
Try anything funny and the computer has several safety measures to delete your files.
As soon as the payment is received the crypted files will be returned to normal.
       Thank you        
Please, send $
 worth of Bitcoin here:
FormBackground
Form1
.fun
dataGridViewEncryptedFiles
Deleted
ColumnDeleted
Path
ColumnPath
FormEncryptedFiles
EncryptedFiles
Address.txt
You are about to make a very bad decision. Are you sure about it?
Great job, I'm decrypting your files...
Decrypting your files. It will take for a while. After done I will close and completely remove myself from your computer.
Great job
You did not sent me enough! Try again!
You haven't made payment yet! Try again!
Are you connected to the internet? Try again!
 files will be deleted
Lucida Console
labelWelcome
I want to play a game
labelTask
All you have to do...
textBoxAddress
12Xspzstah37626slkwKhsKSHA
buttonCheckPayment
I made a payment, now give me back my files!
buttonViewEncryptedFiles
View encrypted files
Lucida Sans Unicode
labelCountDown
59:59
labelFilesToDelete
1 file will be deleted.
FormGame
Main.Properties.Resources
ExtensionsToEncrypt
Jigsaw
StartModeDebug
vanityAddresses
http://btc.blockr.io/api/v1/
coin/info/
status
error
data
markets
coinbase
value
address/balance/
balance
\DeleteItself.bat
:del
 del "{0}"
if exist "{0}" goto del
del %0
FileSystemSimulation
TxtTest.txt
I am a txt test.
NotTxtTest.nottxt
I am NOT a txt test.
C:\Windows
OoIsAwwF23cICQoLDA0ODe==
EncryptedFileList.txt
SOFTWARE\Microsoft\Windows\CurrentVersion\Run
.zip
{0}.{1}
newtonsoft.json
costura.newtonsoft.json.dll.zip
Firefox
Copyright 1999-2012 Firefox and Mozzilla developers. All rights reserved.
37.0.2.5583
.fun
OoIsAwwF23cICQoLDA0ODe==Run
VS_VERSION_INFO
VarFileInfo
Translation
StringFileInfo
000004b0
Comments
CompanyName
FileDescription
Firefox
FileVersion
37.0.2.5583
InternalName
BitcoinBlackmailer.exe
LegalCopyright
Copyright 1999-2012 Firefox and Mozzilla developers. All rights reserved.
LegalTrademarks
OriginalFilename
BitcoinBlackmailer.exe
ProductName
Firefox
ProductVersion
37.0.2.5583
Assembly Version
37.0.2.5583
```

</details>

### 3.4 Interesting Windows / .NET API references

Next I grep the full strings output (ASCII, `-a`) for names related to file operations, registry, crypto, processes and startup behaviour.

```
(02/12 00:45) >_ strings -a jigsaw | grep -Ei 'CreateFile|WriteFile|DeleteFile|RegSetValue|RegCreateKey|MoveFile|Crypt|Process|Startup'
```

<details>
<summary>Grep output</summary>

```
EncryptionFileExtension
MaxFilesizeToEncryptInBytes
EncryptionPassword
StartupMethod
FormEncryptedFiles
dataGridViewEncryptedFiles
FormEncryptedFiles_Load
buttonViewEncryptedFiles
DeleteFiles
buttonViewEncryptedFiles_Click
get_ExtensionsToEncrypt
ExtensionsToEncrypt
Process
ProcessModule
EncryptedFileListPath
EncryptedFiles
EncryptFileSystem
GetEncryptedFiles
CreateFileSystemSimulation
GetExtensionsToEncrypt
EncryptFiles
encryptionExtension
extensionsToEncrypt
DecryptFiles
EncryptFile
DecryptFile
System.Security.Cryptography
AesCryptoServiceProvider
ICryptoTransform
CryptoStream
CryptoStreamMode
<EncryptFileSystem>b__4_0
<EncryptFiles>b__9_1
<EncryptFiles>b__9_2
<EncryptFiles>b__9_3
<EncryptFiles>b__9_4
<EncryptFiles>b__9_5
<EncryptFiles>b__9_6
<EncryptFiles>b__0
SetStartup
startupMethod
SetStartupFolder
SetStartupRegistry
RemoveStartupRegistry
StartupMethodType
StartupFolder
ProcessedByFody
GetProcessesByName
CreateEncryptor
```

</details>

### 3.5 What the strings tell me

The investigated sample is a 32-bit Windows PE executable compiled as a .NET application using the x86 architecture. The executable uses Windows Forms for its graphical interface.

**SHA-256:** `3ae96f73d805e1d3995253db4d910300d8442ea603737a1428b613061e7f61e7`

| String / API | What it suggests |
| --- | --- |
| `AesCryptoServiceProvider`, `CryptoStream`, `CreateEncryptor`, `EncryptFile`, `DecryptFile` | AES-based file encryption. It also has its own decryption routine, which would be used after a "successful" payment |
| `ExtensionsToEncrypt`, `EncryptionFileExtension`, `.fun` | It only targets files with certain extensions and appends `.fun` to them |
| `MaxFilesizeToEncryptInBytes` | There is a maximum file size it will encrypt (I tested this with `big.txt`) |
| `EncryptionPassword`, `OoIsAwwF23cICQoLDA0ODe==` | Possible hard-coded key material. Needs confirming in a decompiler |
| `SetStartupRegistry`, `SetStartupFolder`, `RemoveStartupRegistry`, `SOFTWARE\Microsoft\Windows\CurrentVersion\Run` | Persistence through the registry Run key and the Startup folder |
| `Drpbx\drpbx.exe`, `Frfx\firefox.exe`, `System32Work\` | Drop locations with names that imitate Dropbox, Firefox and a Windows system folder |
| `EncryptedFileList.txt`, `FormEncryptedFiles` | A tracking file for encrypted files plus a window to show them |
| `http://btc.blockr.io/api/v1/`, `coin/info/`, `address/balance/` | Bitcoin price lookup and payment verification through an API |
| `\DeleteItself.bat`, `:del`, `if exist ... goto del` | Self-deletion batch script, used after the files are "decrypted" |
| `labelCountDown`, `59:59`, `labelFilesToDelete`, `After 72 hours all that are left will be deleted` | Countdown timer and progressive file deletion |
| `FileSystemSimulation`, `StartModeDebug`, `TxtTest.txt`, `NotTxtTest.nottxt` | Debug / test code left in the final binary |
| `costura.newtonsoft.json.dll.zip`, `ProcessedByFody` | Dependencies are embedded with Costura.Fody |
| `Firefox`, `37.0.2.5583`, `Copyright 1999-2012 Firefox and Mozzilla developers` | Fake version info to look like Firefox (note the misspelling "Mozzilla") |
| `Address.txt`, `vanityAddresses`, `12Xspzstah37626slkwKhsKSHA` | Bitcoin address handling. See the note below |
| `Congratulations. Your software has been registered. Confirmation code 994759` | A decoy "software registered" message, most likely to look harmless when it starts |

> **Note on the Bitcoin address:** the string `12Xspzstah37626slkwKhsKSHA` is not what the ransom window actually showed. The window displayed a different address (`13VEVaJUMdJyQ7tPfBaVNKj2dS9ahU1z`). The static string contains a lowercase `l`, which is not a valid Base58 character, so it is most likely a default / placeholder value in the text box. The real address presumably comes from `vanityAddresses` or `Address.txt` (to be confirmed in the decompiler).

Additional behaviours seen in the strings:

- A ransom note demanding Bitcoin payment.
- Progressive deletion of encrypted files.
- An `EncryptedFileList.txt` tracking file.
- A self-deletion batch script (`DeleteItself.bat`).
- Bitcoin payment verification API references.
- Firefox-related executable version metadata, despite the internal filename `BitcoinBlackmailer.exe`.

These findings indicate that the sample implements file encryption, persistence, ransom payment verification and file deletion functionality. I will verify each of these behaviours through controlled execution and forensic artefact collection in the sections below.

---

## 4. Setting Up Evidence Which Will Later Be Encrypted

I set up a Windows 11 virtual machine on which I will deploy the Jigsaw ransomware.

I created a few test files, which will later be encrypted, to test which types and extensions are targeted.

```powershell
PS C:\Users\victim\Desktop> "Test document" | Out-File C:\Users\victim\Desktop\document.txt
PS C:\Users\victim\Desktop> "Upper Extension" | Out-File C:\Users\victim\Desktop\upper.TXT
PS C:\Users\victim\Desktop> "logs" | Out-File C:\Users\victim\Desktop\mylogs.log
PS C:\Users\victim\Desktop> "excluded file" | Out-File C:\Windows\Temp\excluded.txt
PS C:\Users\victim\Desktop> fsutil file createnew C:\Users\victim\Desktop\big.txt 11000000
File C:\Users\victim\Desktop\big.txt is created
```

I created 5 files, four on the Desktop and one in a different location, to check which of them end up encrypted. Each one tests a different idea:

| File | What I am testing |
| --- | --- |
| `document.txt` | A normal text file. This is my control, it should be encrypted |
| `upper.TXT` | Same type but with an **uppercase** extension, to see if extension matching is case-sensitive |
| `mylogs.log` | A different extension (`.log`), to see if it is in the target list |
| `C:\Windows\Temp\excluded.txt` | A file in a different location, to see whether the ransomware walks the whole filesystem or skips some folders (the binary contains the string `C:\Windows`) |
| `big.txt` | 11,000,000 bytes (over 10,000,000), to see if file size matters (the binary has `MaxFilesizeToEncryptInBytes`) |

To verify integrity later I took hashes of each file.

```powershell
PS C:\Users\victim\Desktop> (Get-FileHash document.txt).Hash
1833C99BC48B404B3EFF83898F3AA9DC1744E0244E68AAA5E62058BF115F8B82
PS C:\Users\victim\Desktop> (Get-FileHash upper.TXT).Hash
6021FFF75D753E5491810E7E49AB6499FBE0F6ED7CD66925A802A6DDB02881C3
PS C:\Users\victim\Desktop> (Get-FileHash mylogs.log).Hash
FD37AF6E2E8C87D4718CF75C34658C9FA19E68BF449847E0FA78B8D01CC5FC89
PS C:\Users\victim\Desktop> (Get-FileHash "C:\Windows\Temp\excluded.txt").Hash
AFC71139234ACBD1833AE66FBAC2BFDD8936C2461004FE039A92C693374C0E8C
PS C:\Users\victim\Desktop> (Get-FileHash big.txt).Hash
3D54E6C1AA5D57CDCFC8800BE156E67F3F74AF9F7DC597F1E122C2F1EB864E46
```

![Test files created and hashed](images/image1.png)
*Figure 1: Test files created on the victim VM and their SHA-256 hashes.*

| File                           | SHA-256 Hash (before)                                              |
| ------------------------------ | ------------------------------------------------------------------ |
| `document.txt`                 | `1833C99BC48B404B3EFF83898F3AA9DC1744E0244E68AAA5E62058BF115F8B82` |
| `upper.TXT`                    | `6021FFF75D753E5491810E7E49AB6499FBE0F6ED7CD66925A802A6DDB02881C3` |
| `mylogs.log`                   | `FD37AF6E2E8C87D4718CF75C34658C9FA19E68BF449847E0FA78B8D01CC5FC89` |
| `C:\Windows\Temp\excluded.txt` | `AFC71139234ACBD1833AE66FBAC2BFDD8936C2461004FE039A92C693374C0E8C` |
| `big.txt`                      | `3D54E6C1AA5D57CDCFC8800BE156E67F3F74AF9F7DC597F1E122C2F1EB864E46` |

Once the test files are ready, I proceed to collect the baseline: all of the forensic evidence *before* the ransomware is deployed.

---

## 5. Collecting a Baseline of the System

First thing I did was turn off the real-time protection of Windows Defender, otherwise it would quarantine the sample (and my tools).

![Windows Defender real-time protection turned off](images/image2.png)
*Figure 2: Real-time protection disabled for the lab.*

A baseline is what lets me say later "this changed because of the ransomware". Without it, everything I find afterwards is just a pile of files with no context.

### 5.1 Export all currently running processes

I exported all the processes currently running into a CSV file with this command:

```powershell
Get-Process |
Select-Object Name, Id, Path |
Export-Csv C:\Users\victim\Desktop\baseline_before_ransomware_encryption\processes-before.csv -NoTypeInformation
```

`processes-before.csv` is the list of everything running before the ransomware starts.

### 5.2 Collect registry hives

Next, I collected the registry hives from PowerShell.

Command: `reg save HKLM\REGISTRY_NAME C:\PATH_TO_EXPORTED_FILE\SYSTEM.hiv /y`

```powershell
PS C:\Users\victim\Desktop\baseline_before_ransomware_encryption> reg save HKLM\SYSTEM SYSTEM.hiv /y
The operation completed successfully.

PS C:\Users\victim\Desktop\baseline_before_ransomware_encryption> reg save HKLM\SOFTWARE SOFTWARE.hiv /y
The operation completed successfully.

PS C:\Users\victim\Desktop\baseline_before_ransomware_encryption> reg save HKLM\SAM SAM.hiv /y
The operation completed successfully.

PS C:\Users\victim\Desktop\baseline_before_ransomware_encryption> reg save HKLM\SECURITY SECURITY.hiv /y
The operation completed successfully.
```

Now I have four files, `SYSTEM.hiv`, `SOFTWARE.hiv`, `SAM.hiv` and `SECURITY.hiv`, which hold the four HKLM registry hives. HKLM is HKEY_LOCAL_MACHINE, the system-wide configuration.

Next I saved the HKCU hive. HKCU is HKEY_CURRENT_USER, the configuration of the user that is logged in. Our current user is `victim`, which is also the Local Administrator of the system. This one matters a lot for this sample because the `Run` key persistence it contains lives under HKCU.

Command: `reg save HKCU C:\PATH_TO_EXPORTED_FILE\NTUSER.hiv /y`

```powershell
PS C:\Users\victim\Desktop\baseline_before_ransomware_encryption> reg save HKCU NTUSER.hiv /y
The operation completed successfully.
```

To verify integrity later I took hashes of each file.

```powershell
PS C:\Users\victim\Desktop\baseline_before_ransomware_encryption> (Get-FileHash NTUSER.hiv).Hash
266D511521F60B52949AF3D688FF15189BB9017AF50A2EABD6B8598ECD9A6A03
PS C:\Users\victim\Desktop\baseline_before_ransomware_encryption> (Get-FileHash SAM.hiv).Hash
1849444787F09536DC698BAB8400CCCA024AD8850F1AE097B349BDAE9C842DA3
PS C:\Users\victim\Desktop\baseline_before_ransomware_encryption> (Get-FileHash SECURITY.hiv).Hash
47743E351FE1A668E1B5A32F9A276C243A466D28C64CF2118FC89831A43E1E67
PS C:\Users\victim\Desktop\baseline_before_ransomware_encryption> (Get-FileHash SOFTWARE.hiv).Hash
DD7CF5B2F12F11626C4043CCD75574B6C84C109FBF7AF68E63CC0CCAADC090F4
PS C:\Users\victim\Desktop\baseline_before_ransomware_encryption> (Get-FileHash SYSTEM.hiv).Hash
D82D19C2A88A89557A7224F0BC063125231DC515045A44515619D4A8C78AD1DE
```

![Registry hives saved and hashed](images/image3.png)
*Figure 3: Baseline registry hives and their hashes.*

| Registry Hive  | SHA-256 Hash                                                       |
| -------------- | ------------------------------------------------------------------ |
| `NTUSER.hiv`   | `266D511521F60B52949AF3D688FF15189BB9017AF50A2EABD6B8598ECD9A6A03` |
| `SAM.hiv`      | `1849444787F09536DC698BAB8400CCCA024AD8850F1AE097B349BDAE9C842DA3` |
| `SECURITY.hiv` | `47743E351FE1A668E1B5A32F9A276C243A466D28C64CF2118FC89831A43E1E67` |
| `SOFTWARE.hiv` | `DD7CF5B2F12F11626C4043CCD75574B6C84C109FBF7AF68E63CC0CCAADC090F4` |
| `SYSTEM.hiv`   | `D82D19C2A88A89557A7224F0BC063125231DC515045A44515619D4A8C78AD1DE` |

### 5.3 Filesystem baselining

Next I collected the filesystem contents in two ways and stored both as CSV files:

1. **Metadata of every file on `C:\`**: filename, length, attributes, creation / last write / last access time. This is wide but cheap.
2. **Metadata plus SHA-256 of the folders where malware usually lives or leaves traces** (Users, ProgramData, Temp, Tasks, Prefetch, System32, SysWOW64, Program Files). Hashing is slow, so I limited it to these.

First command:

```powershell
Get-ChildItem "C:\" -Recurse -Force -File -ErrorAction SilentlyContinue |
Select-Object FullName, Length, Attributes, CreationTime, LastWriteTime, LastAccessTime |
Export-Csv "C:\Users\victim\Desktop\baseline_before_ransomware_encryption\fs-full-metadata-before.csv" -NoTypeInformation
```

Second command:

```powershell
Get-ChildItem "C:\Users","C:\ProgramData","C:\Windows\Temp","C:\Windows\System32\Tasks","C:\Windows\Prefetch","C:\Windows\System32","C:\Windows\SysWOW64","C:\Windows\Tasks","C:\Program Files","C:\Program Files (x86)" -Recurse -Force -File -ErrorAction SilentlyContinue |
ForEach-Object {
    [PSCustomObject]@{
        FullName      = $_.FullName
        Length        = $_.Length
        Attributes    = $_.Attributes
        CreationTime  = $_.CreationTime
        LastWriteTime = $_.LastWriteTime
        SHA256        = (Get-FileHash $_.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
    }
} |
Export-Csv "C:\Users\victim\Desktop\baseline_before_ransomware_encryption\fs-hashed-before.csv" -NoTypeInformation
```

### 5.4 Zip and transfer files from VM to host

The whole baseline is ready now.

```powershell
PS C:\Users\victim\Desktop\baseline_before_ransomware_encryption> dir

Mode                 LastWriteTime         Length Name
----                 -------------         ------ ----
-a----        03-12-2026     18:29       44061292 fs-full-metadata-before.csv
-a----        03-12-2026     18:32       16836772 fs-hashed-before.csv
-a----        03-12-2026     18:03        1929216 NTUSER.hiv
-a----        03-12-2026     17:42           7238 processes-before.csv
-a----        03-12-2026     17:49          53248 SAM.hiv
-a----        03-12-2026     17:49          40960 SECURITY.hiv
-a----        03-12-2026     17:49       93704192 SOFTWARE.hiv
-a----        03-12-2026     17:48       17133568 SYSTEM.hiv
```

![Baseline folder listing](images/image4.png)
*Figure 4: Contents of the baseline folder.*

| File                          | SHA-256 Hash                                                       |
| ----------------------------- | ------------------------------------------------------------------ |
| `fs-full-metadata-before.csv` | `761A6E12D2BC5CAFD2D193569357F3A6E14E832373BDF48E43DDC606937B2A55` |
| `fs-hashed-before.csv`        | `1A4F177C6638F7AEDEC501793655454B15561C3392D0B53832861780E634E234` |
| `NTUSER.hiv`                  | `266D511521F60B52949AF3D688FF15189BB9017AF50A2EABD6B8598ECD9A6A03` |
| `processes-before.csv`        | `C54A60E010E831A306C7877644C7B10A42E265DC6AC29DE59976EEC396A216D8` |
| `SAM.hiv`                     | `1849444787F09536DC698BAB8400CCCA024AD8850F1AE097B349BDAE9C842DA3` |
| `SECURITY.hiv`                | `47743E351FE1A668E1B5A32F9A276C243A466D28C64CF2118FC89831A43E1E67` |
| `SOFTWARE.hiv`                | `DD7CF5B2F12F11626C4043CCD75574B6C84C109FBF7AF68E63CC0CCAADC090F4` |
| `SYSTEM.hiv`                  | `D82D19C2A88A89557A7224F0BC063125231DC515045A44515619D4A8C78AD1DE` |

Zip the directory:

```powershell
PS C:\Users\victim\Desktop> Compress-Archive -Path .\baseline_before_ransomware_encryption\ -DestinationPath .\baseline_before_ransomware_encryption.zip
PS C:\Users\victim\Desktop> (Get-FileHash .\baseline_before_ransomware_encryption.zip).Hash
223021404631B8404E80F2CA468227AF498B2910B925E62FFF9F9E304AAE12D4
```

I transferred `baseline_before_ransomware_encryption.zip` to my Linux host. On the host I started an upload server and on the VM I POSTed the file to it:

```bash
python3 -m uploadserver 8000
```

```powershell
curl.exe -X POST -F "files=@C:\Users\victim\Desktop\baseline_before_ransomware_encryption.zip" http://172.16.19.1:8000/upload
```

On my host:

```bash
(03/12 18:42) >_ sha256sum baseline_before_ransomware_encryption.zip
223021404631b8404e80f2ca468227af498b2910b925e62fff9f9e304aae12d4  baseline_before_ransomware_encryption.zip
```

The hashes match, integrity verified.

> **Why moving the baseline off the VM matters:** the ransomware later encrypted files from my own working folders too (for example `commands.txt` and `processes-before.csv` show up in its encrypted list, see [section 7.1](#71-what-got-encrypted)). Because I had already copied the baseline to the host, my evidence was safe.

---

## 6. Dynamic Analysis

### 6.1 Setup

I copied the sample and my tools into the VM.

```powershell
PS C:\Users\victim\Desktop> Invoke-WebRequest -Uri "http://172.16.19.1:8000/Ransomware.Jigsaw/jigsaw.exe" -OutFile .\jigsaw.exe
PS C:\Users\victim\Desktop> dir
Mode                 LastWriteTime         Length Name
----                 -------------         ------ ----
-a----        03-12-2026     19:21         290304 jigsaw.exe
```

```powershell
PS C:\Windows\Jigsaw> Invoke-WebRequest -Uri "http://172.16.19.1:8000/fakenet.exe" -OutFile .\fakenet.exe
PS C:\Windows\Jigsaw> Invoke-WebRequest -Uri "http://172.16.19.1:8000/winpmem.exe" -OutFile .\winpmem.exe
PS C:\Windows\Jigsaw> dir
Mode                 LastWriteTime         Length Name
----                 -------------         ------ ----
-a----        03-12-2026     19:18        8182856 fakenet.exe
-a----        03-12-2026     19:18        5257728 winpmem.exe
```

I also used the Group Policy Editor to disable Microsoft Defender completely, since turning off real-time protection alone can get re-enabled.

Properties of the ransomware binary in Windows Explorer:

<img src="images/image5.png" width="40%">

The ransomware's description reads `firefox`.

<img src="images/image6.png" width="50%">

Size: 283 KB, Type: executable.

<img src="images/image7.png" width="50%">

Product Name: firefox, Original Filename: `BitcoinBlackmailer.exe`.

This matches what I saw in the strings: the file is dressed up as Firefox, but the original filename gives it away.

### 6.2 Launching FakeNet-NG and recording the time

I launched FakeNet-NG with the command:

```powershell
.\fakenet.exe -l C:\Windows\Jigsaw\evidence-after\fakenet\fakenet.log
```

![FakeNet-NG running](images/image8.png)
*Figure 5: FakeNet-NG started and logging.*

FakeNet-NG records every network connection the ransomware tries to make and answers them with fake responses, so the sample thinks it is online while nothing leaves the lab. (By default it answers DNS queries with `192.0.2.123`, a reserved documentation address, which is what you see in the log later.)

I then launched a transcript, which records all the commands I type, for logging:

```powershell
Start-Transcript -Path C:\Windows\Jigsaw\evidence-after\transcript.log
```

![PowerShell transcript started](images/image9.png)
*Figure 6: Transcript started.*

I noted the launch time so I can line up everything else later:

```powershell
PS C:\Users\victim> Get-Date -Format o
2026-12-04T16:03:18.8326926+05:30
```

### 6.3 Launching the ransomware

I get Unknown Publisher warnings twice. The first one is for `jigsaw.exe`:

![Unknown publisher warning for jigsaw.exe](images/image10.png)
*Figure 7: First Unknown Publisher warning (jigsaw.exe).*

The ransomware then launches another process from `\AppData\Local\Drpbx\drpbx.exe`, which triggers the second warning:

![Unknown publisher warning for drpbx.exe](images/image11.png)
*Figure 8: Second Unknown Publisher warning (drpbx.exe).*

Next, I get this message:

![Message shown after launch](images/image12.png)
*Figure 9: Message box shown after launch.*

To check that the ransomware is running, I ran:

```powershell
Get-Process jigsaw,drpbx,firefox -ErrorAction SilentlyContinue | Format-Table Id,Name,Path
```

And I got a confirmed output:

![Get-Process output showing drpbx](images/image13.png)
*Figure 10: `drpbx.exe` is running with PID 884.*

The `drpbx.exe` process with PID 884 has launched. This tells me the original `jigsaw.exe` copies itself to `%LocalAppData%\Drpbx\drpbx.exe` and continues running from there, which is a classic way to hide inside a folder that looks like a legitimate app.

### 6.4 First look at the ransomware

Billy the Puppet from the horror movie franchise Saw appears on the screen, inside a window that I cannot minimize, only resize. The window shows the ransom note, a countdown timer, a counter ("1 file will be deleted"), the *View encrypted files* button, the Bitcoin address and the *I made a payment* button.

![Ransomware window](images/image14.png)
*Figure 11: The Jigsaw ransom window.*

### 6.5 Acquisition of evidence

Immediately after the window appeared I took a RAM dump with WinPmem. Memory is the most volatile evidence, so it goes first, and since I took it right away the process was still mid-encryption, which is the best time to catch things like keys or file lists in memory.

```powershell
Get-Date -Format o
.\winpmem.exe acquire --progress C:\Windows\Jigsaw\evidence-after\jigsaw-memory.mem
Get-Date -Format o
```

![WinPmem acquisition started](images/image15.png)
*Figure 12: Memory acquisition started.*

![WinPmem acquisition finished](images/image16.png)
*Figure 13: Memory acquisition finished.*

This ransomware creates `EncryptedFileList.txt` once it finishes encrypting all the files, so I used it as my "encryption is done" signal. This loop checks every 5 seconds until the file exists:

```powershell
while (-not (Test-Path C:\Users\victim\AppData\Roaming\System32Work\EncryptedFileList.txt)) { Start-Sleep 5 }
```

![Waiting for EncryptedFileList.txt](images/image17.png)
*Figure 14: Waiting until the encrypted file list shows up.*

If nothing appears, this searches for the file anywhere under AppData:

```powershell
Get-ChildItem C:\Users\victim\AppData -Recurse -Filter EncryptedFileList.txt -ErrorAction SilentlyContinue
```

The ransomware has now encrypted all the files.

### 6.6 Post-encryption evidence collection

Once everything was encrypted, I collected the same categories of evidence as in the baseline so I can compare them.

**1. Processes (with parent process, command line and creation time):**

```powershell
Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine,CreationDate | Export-Csv C:\Windows\Jigsaw\evidence-after\processes-after.csv -NoTypeInformation
```

This is richer than the baseline `Get-Process` export because it has the parent process, which lets me confirm who spawned `drpbx.exe`.

**2. The test files (copied manually and recursively):**

```powershell
Copy-Item C:\Users\victim\Desktop\* C:\Windows\Jigsaw\evidence-after\TestFiles-after\Desktop -Recurse -Force
Copy-Item C:\Windows\Temp\* C:\Windows\Jigsaw\evidence-after\TestFiles-after\Temp -Recurse -Force
```

I then collected the files I created at the start:

- `document.txt`
- `upper.TXT`
- `mylogs.log`
- `C:\Windows\Temp\excluded.txt`
- `big.txt`

![Test files after encryption](images/image18.png)
*Figure 15: Test files after the ransomware ran.*

I tried to take the hashes of all of these files:

![Hashing attempt](images/image19.png)
*Figure 16: `Get-FileHash document.txt` fails, because the file was renamed.*

`document.txt` was encrypted and its name changed from `document.txt` to `document.txt.fun`, so I had to hash the new name.

![Hashes after encryption](images/image20.png)
*Figure 17: Hashes of the test files after execution.*

| File | Previous SHA-256 Hash | New SHA-256 Hash | Verdict |
|---|---|---|---|
| `document.txt` (now `document.txt.fun`) | `1833C99BC48B404B3EFF83898F3AA9DC1744E0244E68AAA5E62058BF115F8B82` | `6B1C0E89C721C4F1A53E4AFC4D4711E9F4B3CB9F3ED24032586ECC7585505E31` | **Changed / encrypted** |
| `upper.TXT` | `6021FFF75D753E5491810E7E49AB6499FBE0F6ED7CD66925A802A6DDB02881C3` | `6021FFF75D753E5491810E7E49AB6499FBE0F6ED7CD66925A802A6DDB02881C3` | Not changed |
| `mylogs.log` | `FD37AF6E2E8C87D4718CF75C34658C9FA19E68BF449847E0FA78B8D01CC5FC89` | `FD37AF6E2E8C87D4718CF75C34658C9FA19E68BF449847E0FA78B8D01CC5FC89` | Not changed |
| `C:\Windows\Temp\excluded.txt` | `AFC71139234ACBD1833AE66FBAC2BFDD8936C2461004FE039A92C693374C0E8C` | `AFC71139234ACBD1833AE66FBAC2BFDD8936C2461004FE039A92C693374C0E8C` | Not changed |
| `big.txt` | `3D54E6C1AA5D57CDCFC8800BE156E67F3F74AF9F7DC597F1E122C2F1EB864E46` | `3D54E6C1AA5D57CDCFC8800BE156E67F3F74AF9F7DC597F1E122C2F1EB864E46` | Not changed |

**Result:**

- 1 file changed: `document.txt`, which became `document.txt.fun`.
- 4 files remained unchanged.
- The SHA-256 of `document.txt.fun` is different from the original, so its contents changed.

**What each test tells me:**

| Test | Outcome | Conclusion |
| --- | --- | --- |
| `document.txt` | Encrypted, renamed to `.fun` | `.txt` is in the target list |
| `upper.TXT` | Untouched | The extension match appears to be **case-sensitive** (`.TXT` was not matched) |
| `mylogs.log` | Untouched | `.log` is not in the target extension list |
| `C:\Windows\Temp\excluded.txt` | Untouched | Even a `.txt` file in this location was skipped, which fits the `C:\Windows` string in the binary (likely an excluded path) |
| `big.txt` (11 MB) | Untouched | Files above a size limit are skipped (matches `MaxFilesizeToEncryptInBytes`) |

> The exact extension list, excluded folders and size limit are things I will confirm by decompiling the sample. Right now these are conclusions from black-box testing.

**3. Registry hives:**

```powershell
reg save HKLM\SYSTEM C:\Windows\Jigsaw\evidence-after\Registry\SYSTEM.hiv /y
reg save HKLM\SOFTWARE C:\Windows\Jigsaw\evidence-after\Registry\SOFTWARE.hiv /y
reg save HKLM\SAM C:\Windows\Jigsaw\evidence-after\Registry\SAM.hiv /y
reg save HKLM\SECURITY C:\Windows\Jigsaw\evidence-after\Registry\SECURITY.hiv /y
reg save HKCU C:\Windows\Jigsaw\evidence-after\Registry\NTUSER.hiv /y
```

![Registry hives saved after execution](images/image21.png)
*Figure 18: Registry hives collected after execution.*

**4. The ransomware's own files** (the three folders named in its strings):

```powershell
Copy-Item C:\Users\victim\AppData\Roaming\System32Work C:\Windows\Jigsaw\evidence-after\artifacts\artifacts-System32Work -Recurse -Force
Copy-Item C:\Users\victim\AppData\Roaming\Frfx C:\Windows\Jigsaw\evidence-after\artifacts\artifacts-Frfx -Recurse -Force
Copy-Item C:\Users\victim\AppData\Local\Drpbx C:\Windows\Jigsaw\evidence-after\artifacts\artifacts-Drpbx -Recurse -Force
```

![Ransomware artefacts copied](images/image22.png)
*Figure 19: The ransomware's own artefacts saved as evidence.*

**5. Filesystem metadata and hashes** (the same two commands as in the baseline, so the results can be diffed):

```powershell
Get-ChildItem "C:\" -Recurse -Force -File -ErrorAction SilentlyContinue |
Select-Object FullName,Length,Attributes,CreationTime,LastWriteTime,LastAccessTime |
Export-Csv "C:\Windows\Jigsaw\evidence-after\fs-full-metadata-after.csv" -NoTypeInformation

Get-ChildItem "C:\Users","C:\ProgramData","C:\Windows\Temp","C:\Windows\System32\Tasks","C:\Windows\Prefetch","C:\Windows\System32","C:\Windows\SysWOW64","C:\Windows\Tasks","C:\Program Files","C:\Program Files (x86)" -Recurse -Force -File -ErrorAction SilentlyContinue |
ForEach-Object {
    [PSCustomObject]@{
        FullName = $_.FullName
        Length   = $_.Length
        SHA256   = (Get-FileHash $_.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
    }
} |
Export-Csv "C:\Windows\Jigsaw\evidence-after\fs-hashed-after.csv" -NoTypeInformation
```

![Filesystem snapshot after execution](images/image23.png)
*Figure 20: Filesystem metadata and hashes taken again after the ransomware ran.*

> `fs-hashed-after.csv` only has `FullName`, `Length` and `SHA256`, while `fs-hashed-before.csv` also has `Attributes`, `CreationTime` and `LastWriteTime`. This is fine for hash comparison, and timestamp comparison can use `fs-full-metadata-*.csv`.

**6. Stop FakeNet-NG and keep its output:**

1. In the FakeNet window press `Ctrl+C`.
2. Wait for the line `Generated new HTML report: report_...html`, then press Enter.
3. From a second window, go to the folder where `fakenet.exe` is and copy the capture files:

```powershell
Copy-Item .\packets_*.pcap,.\http_*.txt C:\Windows\Jigsaw\evidence-after\fakenet\ -Force
```

![FakeNet stopped and files saved](images/image24.png)
*Figure 21: FakeNet-NG stopped and its output saved.*

(FakeNet-NG ended with a Python `UnicodeDecodeError` while printing a binary HTTP POST, which came from the OneDrive telemetry request. It happened during shutdown, and the pcap / log files were still copied successfully.)

### 6.7 Packaging, hashing and transferring the evidence

Stop the transcript, zip everything except the (large) memory image, then hash both files:

```powershell
Stop-Transcript

Get-ChildItem C:\Windows\Jigsaw\evidence-after -Force |
Where-Object { $_.Name -ne "jigsaw-memory.mem" } |
Compress-Archive -DestinationPath C:\Windows\Jigsaw\after-evidence.zip -Force

Get-FileHash C:\Windows\Jigsaw\after-evidence.zip,C:\Windows\Jigsaw\evidence-after\jigsaw-memory.mem -Algorithm SHA256 | Select-Object Hash,Path
```

On the host I started the upload server again:

```bash
python3 -m uploadserver 8000
```

![Upload server started on the host](images/image25.png)
*Figure 22: Upload server started on my host machine to receive the evidence.*

I zipped the evidence and took the hash of the zip file and the memory dump:

![Evidence zipped and hashed](images/image26.png)
*Figure 23: `after-evidence.zip` (about 87 MiB) created and both files hashed.*

Then I used `curl` to upload both files:

```powershell
curl.exe -X POST -F "files=@C:\Windows\Jigsaw\after-evidence.zip" http://172.16.19.1:8000/upload
curl.exe -X POST -F "files=@C:\Windows\Jigsaw\evidence-after\jigsaw-memory.mem" http://172.16.19.1:8000/upload
```

![Uploading evidence with curl](images/image27.png)
*Figure 24: Both files uploaded with curl.*

I received both files on my host system and verified their integrity:

![Files received on the host](images/image28.png)
*Figure 25: Both files received on the host and re-hashed.*

```powershell
PS C:\Windows\Jigsaw> Get-FileHash C:\Windows\Jigsaw\after-evidence.zip,C:\Windows\Jigsaw\evidence-after\jigsaw-memory.mem -Algorithm SHA256 | Select-Object Hash,Path

Hash                                                             Path
----                                                             ----
B6800E2979E9199487CA5BFE1DB785AFA2844B3D14FBB10B97760EFB13D51A34 C:\Windows\Jigsaw\after-evidence.zip
D6965495494010AAD1FDEEA3D85BFDA736CB6D3AF05A6DE23F4926AAC4E62FA6 C:\Windows\Jigsaw\evidence-after\jigsaw-memory.mem
```

```bash
(04/12 16:37) >_ sha256sum /home/indra/Projects/Jigsaw_ransomware_investigation/after-evidence.zip
b6800e2979e9199487ca5bfe1db785afa2844b3d14fbb10b97760efb13d51a34  /home/indra/Projects/Jigsaw_ransomware_investigation/after-evidence.zip
(04/12 16:37) >_ sha256sum /home/indra/Projects/Jigsaw_ransomware_investigation/jigsaw-memory.mem
d6965495494010aad1fdeea3d85bfda736cb6d3af05a6de23f4926aac4e62fa6  /home/indra/Projects/Jigsaw_ransomware_investigation/jigsaw-memory.mem
```

| Evidence file | SHA-256 (VM and host match) |
| --- | --- |
| `after-evidence.zip` | `B6800E2979E9199487CA5BFE1DB785AFA2844B3D14FBB10B97760EFB13D51A34` |
| `jigsaw-memory.mem` | `D6965495494010AAD1FDEEA3D85BFDA736CB6D3AF05A6DE23F4926AAC4E62FA6` |

Both of them match, integrity verified. I will analyse these files in the next phase.

---

## 7. Behavioural Observations

After the evidence was safely collected I explored more aspects of the ransomware's behaviour.

### 7.1 What got encrypted

Clicking the `View encrypted files` button launches a window which displays the list of all the files encrypted by the ransomware.

![View encrypted files window](images/image29.png)
*Figure 26: The EncryptedFiles window lists every file the ransomware touched.*

Some things I noticed in that list:

- It is not limited to the Desktop. It includes files from `C:\$Recycle.Bin`, `C:\ProgramData` (for example the user account picture `victim.dat`) and many files under `C:\Users\victim\AppData\Local`, such as OneDrive resources (`.png`, `.gif`, `.xml`) and Brave browser files.
- It includes **my own working files**: `commands.txt` and `baseline_before_ransomware_encryption\processes-before.csv`. This is the reason the baseline was copied to the host before detonation.
- The window has a `Deleted` column, which is how the ransomware tracks progressive deletion. It was still empty during my observation, so no files had been deleted yet.
- Files are listed by their original name. On disk they end with `.fun`.

The malware encrypted files with the `.fun` extension:

![Files with the .fun extension](images/image32.png)
*Figure 27: Encrypted files get the `.fun` extension. Windows has no app associated with it.*

### 7.2 Network behaviour

Clicking `I made a payment, now give me back my files!` shows an error, because the address it looks for is not reachable (the lab had no internet at that point):

![DNS error on payment check](images/image30.png)
*Figure 28: Clicking the payment button throws a `WebException` because `btc.blockr.io` cannot be resolved.*

The stack trace is useful because it names the code path: `Main.FormGame.buttonCheckPayment_Click` calls `Main.Tools.Blockr.GetPrice()`, which uses `WebClient.DownloadString`. That matches the `coin/info/` string I found earlier.

I looked up the request on FakeNet-NG:

![FakeNet log showing btc.blockr.io request](images/image31.png)
*Figure 29: FakeNet-NG log showing the request to `btc.blockr.io`.*

It made a `GET` request to `btc[.]blockr[.]io` for the API path `/api/v1/coin/info/`. In the log:

- `svchost.exe` (PID 1244, the Windows DNS client) sends the DNS query for `btc.blockr.io` on behalf of the process.
- `drpbx.exe` (PID 884) then connects to the FakeNet address `192.0.2.123` on TCP port 80 and sends the HTTP request.

This ties the network activity directly to the dropped `drpbx.exe` process, not to `jigsaw.exe`.

The domain does not exist now, since Jigsaw is from 2016, so a real payment check can never succeed today. Other traffic in the log (for example the POSTs to `self.events.data.microsoft.com` from OneDrive and `svchost`) is normal Windows telemetry and should be filtered out of the analysis.

> **Note on timing:** the `btc.blockr.io` request in this screenshot was logged at about 16:57, which is after I had stopped the first FakeNet session (16:27) and uploaded the evidence (16:35). So this request is from a **second FakeNet session** and may not be inside `after-evidence.zip`. If you want the capture to be part of the evidence set, save and hash that session's `.pcap` / `http_*.txt` files too.

### 7.3 Process masquerading and termination behaviour

In Task Manager the process appears as **Firefox**. This is the `FileDescription` / `ProductName` taken from the fake version info, and it is the quickest way a victim could be fooled.

![Task Manager showing the process as Firefox](images/image33.png)
*Figure 30: The ransomware shows up as "Firefox" under Apps in Task Manager.*

I clicked on End task and it gave me a message box with a warning ("You are about to make a very bad decision. Are you sure about it?"), the same text I found in the strings:

![Warning message on End task](images/image34.png)
*Figure 31: Warning shown when ending the "Firefox" task.*

Once I clicked OK, the task ended:

![Task ended after clicking OK](images/image35.png)
*Figure 32: The process disappears from Task Manager after clicking OK.*

So the ransomware tries to scare the user rather than truly stop the process from being killed. This is a good example of why you cannot trust the process name alone. The name says Firefox, the path says `AppData\Local\Drpbx\drpbx.exe`.

### 7.4 After the process ends

The files remained encrypted. Ending the process does not bring them back, and the ransomware has no built-in way to decrypt them unless its payment check passes.

![Files still encrypted after the process ended](images/image36.png)
*Figure 33: After the process ended, the files are still encrypted and there is nothing to open them with.*

> **Note:** "no way to decrypt" is true for the sample on its own, but it does not mean the files are lost forever. Jigsaw is an old sample and the encryption key material appears to be embedded in the binary (see `EncryptionPassword` in the strings), which is why public decryptors for it have existed. I still need to confirm this on my own sample before claiming it either way (see next steps).

---

## 8. Timeline of Events

All times are from the VM clock (IST, `+05:30`) unless noted.

| Date and time | Event |
| --- | --- |
| 02-12-2026 00:38 to 00:45 | Static analysis on the host (`file`, `sha256sum`, `strings`) |
| 03-12-2026 17:42 to 18:32 | Baseline collected (processes, registry hives, filesystem metadata and hashes) |
| 03-12-2026 18:42 | Baseline zip transferred to host, hash verified |
| 03-12-2026 19:18 to 19:21 | FakeNet-NG, WinPmem and `jigsaw.exe` copied into the VM |
| 04-12-2026 16:03:18 | Launch time recorded with `Get-Date -Format o` |
| shortly after launch | `drpbx.exe` (PID 884) started from `AppData\Local\Drpbx`; RAM dump taken |
| about 16:22 | `evidence-after` folder last modified |
| 16:26 | Filesystem metadata and hashes taken again |
| 16:27 | FakeNet-NG stopped, `pcap` and HTTP logs copied |
| 16:32 | `after-evidence.zip` created |
| 16:33 | Hashes of the zip and memory dump calculated |
| 16:35:06 / 16:35:59 | `after-evidence.zip` and `jigsaw-memory.mem` uploaded to the host |
| 16:37 | Hashes verified on the host (match) |
| 16:44 | *View encrypted files* window captured |
| about 16:57 | Second FakeNet-NG session, payment check request to `btc.blockr.io` captured |

---

## 9. Findings, MITRE ATT&CK Mapping and IOCs

### 9.1 What the investigation confirmed

| Behaviour | Evidence | Status |
| --- | --- | --- |
| File encryption with `.fun` extension | `document.txt` became `document.txt.fun` with a different SHA-256 | Confirmed (dynamic) |
| Selective targeting | `.log`, `.TXT`, a file in `C:\Windows\Temp` and an 11 MB file were untouched | Confirmed (dynamic) |
| Self-copy and relaunch as `drpbx.exe` | `Get-Process` output, PID 884, Unknown Publisher warning | Confirmed (dynamic) |
| Masquerading as Firefox | File properties, Task Manager | Confirmed (static + dynamic) |
| Encrypted file tracking | `EncryptedFileList.txt` in `System32Work` and the *View encrypted files* window | Confirmed (dynamic) |
| Payment verification over HTTP | FakeNet-NG log, WebException stack trace | Confirmed (dynamic) |
| Progressive deletion | Strings, countdown and "1 file will be deleted" label | Seen in UI, actual deletion **not observed** |
| Registry Run key / Startup folder persistence | Strings and function names | Static only, **to confirm in NTUSER.hiv diff** |
| Self-deletion with `DeleteItself.bat` | Strings | Static only, not triggered (needs successful "payment") |

### 9.2 MITRE ATT&CK mapping

| Tactic | Technique | How it shows up here |
| --- | --- | --- |
| Initial Access | T1566.001 Phishing: Spearphishing Attachment | Documented delivery method for Jigsaw (not exercised in the lab) |
| Execution | T1204.002 User Execution: Malicious File | The victim has to run `jigsaw.exe` |
| Persistence | T1547.001 Registry Run Keys / Startup Folder | `SetStartupRegistry`, `SetStartupFolder`, `Run` key string (to confirm) |
| Defense Evasion | T1036.005 Masquerading: Match Legitimate Name or Location | Fake Firefox metadata, `drpbx.exe`, `Frfx\firefox.exe`, `System32Work` |
| Defense Evasion | T1070.004 Indicator Removal: File Deletion | `DeleteItself.bat` |
| Command and Control / Discovery | T1071.001 Application Layer Protocol: Web Protocols | HTTP `GET` to `btc[.]blockr[.]io` for payment / price check |
| Impact | T1486 Data Encrypted for Impact | AES encryption of user files, `.fun` extension |
| Impact | T1485 Data Destruction | Threatened and implemented hourly deletion (not observed) |

### 9.3 Indicators of compromise (IOCs)

| Type | Value |
| --- | --- |
| SHA-256 (sample) | `3ae96f73d805e1d3995253db4d910300d8442ea603737a1428b613061e7f61e7` |
| Original filename | `BitcoinBlackmailer.exe` |
| Fake version info | Product `Firefox`, version `37.0.2.5583`, copyright text with "Mozzilla" |
| Dropped file | `%LocalAppData%\Drpbx\drpbx.exe` |
| Folders | `%AppData%\Frfx\` (`firefox.exe`), `%AppData%\System32Work\` |
| Artefact file | `%AppData%\System32Work\EncryptedFileList.txt` |
| Encrypted extension | `.fun` |
| Domain | `btc[.]blockr[.]io` |
| URL path | `/api/v1/coin/info/` (also `address/balance/` in strings) |
| Bitcoin address shown in the ransom window | `13VEVaJUMdJyQ7tPfBaVNKj2dS9ahU1z` |
| Possible Run key value name | `OoIsAwwF23cICQoLDA0ODe==Run` |
| Ransom note phrases | "I want to play a game", "You are about to make a very bad decision" |


On Virustotal 64/71 Vendors flagged it as malicious.  
Popular threat label: trojan.jigsaw/msil.  

https://www.virustotal.com/gui/file/3ae96f73d805e1d3995253db4d910300d8442ea603737a1428b613061e7f61e7

![Virustotal search result of BitcoinBlackmailer](images/image37.png)
*Figure 34: Virustotal search result of BitcoinBlackmailer.exe*


---

## 10. Analysis of evidence

**Analysis of the collected evidence**

### 10.1 Network

Analysing the network logs that fakenet provided, the only network request the ransomware made was to `btc.blockr.io`
It requested to an API path `/api/v1/coin/info/` which does not exist.

### 10.2 Analysis and Decryption of .fun file

The encrypted `.fun` file was examined using `file`, `xxd` and `stat`.

`file` identified the file as generic binary data rather than a recognized file format.
```bash
(05/12 10:42) >_ file document.txt.fun 
document.txt.fun: data
```

The hexadecimal dump showed apparently random binary contents, with no immediately recognizable file header.
```bash
(05/12 10:42) >_ xxd document.txt.fun 
00000000: e796 8e04 a6c5 b893 b7bf e1c1 1e8b 5344  ..............SD
00000010: aee8 4858 0539 a65d 64df 1064 9d6a c2eb  ..HX.9.]d..d.j..
00000020: 76f1 68ea 6fa5 f56d bb49 66f4 b720 69c3  v.h.o..m.If.. i.
```

The file size was 48 bytesm suggesting a block cipher consisting of three 16-byte blocks.
```bash
(05/12 10:42) >_ stat document.txt.fun 
  File: document.txt.fun
  Size: 48        	Blocks: 8          IO Block: 4096   regular file
Device: 0,56	Inode: 4460558     Links: 1
```

The file encryption is most likely AES, we can conclude from our static analysis
```bash
(05/12 10:46) >_ strings jigsaw.exe | grep -i -E 'Aes|Rijndael|CryptoStream|CreateEncryptor|CipherMode|PaddingMode'
AesCryptoServiceProvider
CryptoStream
CryptoStreamMode
CreateEncryptor
```

The 16-byte block structure observed in the encrypted file is also consistent with AES encryption.

During static analysis, the extracted strings revealed a Base64-encoded value:
`OoIsAwwF23cICQoLDA0ODe==`

Decoding this value produced a 16-byte (128-bit) value, suggesting that it could be an AES-128 encryption key.
```bash
(05/12 10:46) >_ python3 -c 'import base64; x=base64.b64decode("OoIsAwwF23cICQoLDA0ODe=="); print("Bytes:", x); print("Length:", len(x))'
Bytes: b':\x82,\x03\x0c\x05\xdbw\x08\t\n\x0b\x0c\r\x0e\r'
Length: 16
```

I used python to test if the decoded base64 string is truly the AES key.
```bash
(.venv) (05/12 10:59) >_ python3 -c 'import base64; from Crypto.Cipher import AES; from Crypto.Util.Padding import unpad; print(unpad(AES.new(base64.b64decode("OoIsAwwF23cICQoLDA0ODe=="), AES.MODE_CBC, bytes([0,1,0,3,5,3,0,1,0,0,2,0,6,7,6,0])).decrypt(open("document.txt.fun","rb").read()),16).decode("utf-16"))'

Test document
```

`document.txt.fun` has been decrypted.  
The key is decoded base64 string `OoIsAwwF23cICQoLDA0ODe==`  

I wrote a python script: [`decryptfun.py`](decryptfun.py)

```bash
(.venv) (05/12 11:03) >_ python decryptfun.py

Decrypt Jigsaw .fun files using the hardcoded AES key and IV.
The decrypted content is written to a new file with the same name and path but without the .fun extension.

Usage:
    python3 decryptfun.py file1.fun file2.fun ...

Example:
    python3 decryptfun.py commands.txt.fun

Dependency:
    Install the required cryptographic library:
    python3 -m pip install cryptography
```

The file decrypted successfully and the hash matched with the original

```bash
(.venv) (05/12 11:04) >_ python decryptfun.py after-evidence/TestFiles-after/Desktop/document.txt.fun 
[+] document.txt.fun -> document.txt  1833C99BC48B404B3EFF83898F3AA9DC1744E0244E68AAA5E62058BF115F8B82

(.venv) (05/12 11:06) >_ sha256sum document.txt
1833c99bc48b404b3eff83898f3aa9dc1744e0244e68aaa5e62058bf115f8b82  document.txt

(.venv) (05/12 11:06) >_ cat document.txt
Test document
```

![Hash matched](images/image38.png)
*Figure 34: Hash matched with the original document.txt*

### 10.3 Analysis of filesystem metadata

I made a python script to record filesystem metadata differences [`fsdiff.py`](fsdiff.py)

```bash
python3 fsdiff.py baseline_before_ransomware_encryption/fs-full-metadata-before.csv after-evidence/fs-full-metadata-after.csv full-meta > fsdiff_metadata.txt
```
and
```bash
python3 fsdiff.py baseline_before_ransomware_encryption/fs-full-metadata-before.csv after-evidence/fs-full-metadata-after.csv  > fsdiff_hashed.txt
```

The results are stored in the Repository: [`fsdiff_hashed.txt`](fsdiff_hashed.txt) & [`fsdiff_metadata.txt`](fsdiff_metadata.txt)

Conclusions: 

### 10.4 Analysis of Registery



---

## 11. Conclusion

Jigsaw is an old and fairly simple ransomware, but it is a very good learning sample because everything it does is easy to observe. It disguises itself as Firefox, relaunches itself from a Dropbox-looking folder, encrypts only certain file types with AES, appends `.fun` to them, keeps a list of everything it touched and uses a countdown with a deletion threat to pressure the victim. Its payment verification depends on a service that has been dead for years, so today it can only ever fail.

From a forensic point of view, the important lessons from this lab were:

- Take a baseline **before** detonation and move it off the victim machine, because the ransomware will encrypt your own notes and evidence too.
- Capture memory **first**, since it is the most volatile evidence.
- Hash everything and verify the hashes after each transfer.
- Do not trust process names. The process called Firefox was actually `drpbx.exe`.
- Static analysis told me nearly everything I later saw dynamically, and the dynamic tests with controlled files turned those suspicions into confirmed behaviours.
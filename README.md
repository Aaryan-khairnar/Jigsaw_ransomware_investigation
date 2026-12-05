# Digital Forensic Investigation of Jigsaw Ransomware

Topic: A comprehensive writeup and report on Jigsaw Ransomware Forensic Investigation  

## Introduction to Jigsaw Ransomware

Jigsaw is a form of encrypting ransomware which was created in 2016.  
It was initially titled "BitcoinBlackmailer", but later came to be known as "Jigsaw" due to featuring an images/image of Billy the Puppet from the Saw film franchise.  
The ransomware encrypts computer files and gradually deletes them, demanding payment of a ransom to decrypt the files and halt the deletion. It was designed to be spread through malicious attachments in spam emails.  

---

## Forensic Artefacts Collection

1. Filetype

```
(02/12 00:38) >_ file jigsaw 
jigsaw: PE32 executable for MS Windows 4.00 (GUI), Intel i386 Mono/.Net assembly, 5 sections
```

The filetype is MS Windows PE32 Executable (32-bit Windows executable). It is Compiled for x86 architecture and is a .NET application.

2. Hash

```
(02/12 00:39) >_ sha256sum jigsaw 
3ae96f73d805e1d3995253db4d910300d8442ea603737a1428b613061e7f61e7  jigsaw
```

3. Strings

Extracting UTF-16LE strings, which are common in Windows binaries.

```
(02/12 00:42) >_ strings -el jigsaw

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

We can check for any interesting windows API references in the ransomware

```
(02/12 00:45) >_ strings -a jigsaw | grep -Ei 'CreateFile|WriteFile|DeleteFile|RegSetValue|RegCreateKey|MoveFile|Crypt|Process|Startup'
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

---

## Static Analysis

The investigated sample is a 32-bit Windows PE executable compiled as a .NET application using the x86 architecture. The executable uses Windows Forms for its graphical interface.

**SHA-256:** `3ae96f73d805e1d3995253db4d910300d8442ea603737a1428b613061e7f61e7`

String analysis revealed references to `AesCryptoServiceProvider`, `CryptoStream`, `EncryptFile`, and `DecryptFile` which means it uses AES-based file encryption functionality.

The executable contains references to the Windows Registry Run key (`SOFTWARE\Microsoft\Windows\CurrentVersion\Run`) and functions named `SetStartupRegistry` and `SetStartupFolder`, indicating potential persistence mechanisms through registry and Startup folder modifications.

The executable also contains an API link: `http://btc.blockr.io/api/v1/` 

Additional strings revealed:
- A ransom note demanding Bitcoin payment.
- References to progressive deletion of encrypted files.
- An `EncryptedFileList.txt` tracking file.
- A self-deletion batch script (`DeleteItself.bat`).
- Bitcoin payment verification API references.
- Firefox-related executable version metadata, despite the internal filename `BitcoinBlackmailer.exe`.

These findings indicate that the sample implements file encryption, persistence, ransom payment verification and file deletion functionality. 

These behaviours will be investigated further through controlled execution and forensic artefact collection.

---

## Setting Up evidence which will later be encrypted

I set up a windows 11 Virtual machine on which I will deploy the Jigsaw ransomware on

I created a few test files, which will later be encrypted, to test which types and extensions are encrypted.

```
PS C:\Users\victim\Desktop> "Test document" | Out-File C:\Users\victim\Desktop\document.txt
PS C:\Users\victim\Desktop> "Upper Extension" | Out-File C:\Users\victim\Desktop\upper.TXT
PS C:\Users\victim\Desktop> "logs" | Out-File C:\Users\victim\Desktop\mylogs.log
PS C:\Users\victim\Desktop> "excluded file" | Out-File C:\Windows\Temp\excluded.txt
PS C:\Users\victim\Desktop> fsutil file createnew C:\Users\victim\Desktop\big.txt 11000000
File C:\Users\victim\Desktop\big.txt is created
```

We created 5 files, four on Desktop and one in a different location to check if all of them end up encrypted
- `document.txt` is a normal text file
- `upper.TXT` is a normal text file but has a the .txt extension in uppercase to see if it bypasses the ransomware's encryption
- `mylogs.log` is a log is a log file, a different extension
- `C:\Windows\Temp\excluded.txt` is a file stored at different location to check if the ransomware encrypts the whole filesystem or only certian files
- `big.txt` is a file which has the size over 10000000 bytes

To verify integrity later I will take hashes of each file

```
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
PS C:\Users\victim\Desktop>
```

![alt text](images/image1.png)

| File                           | SHA-256 Hash                                                       |
| ------------------------------ | ------------------------------------------------------------------ |
| `document.txt`                 | `1833C99BC48B404B3EFF83898F3AA9DC1744E0244E68AAA5E62058BF115F8B82` |
| `upper.TXT`                    | `6021FFF75D753E5491810E7E49AB6499FBE0F6ED7CD66925A802A6DDB02881C3` |
| `mylogs.log`                   | `FD37AF6E2E8C87D4718CF75C34658C9FA19E68BF449847E0FA78B8D01CC5FC89` |
| `C:\Windows\Temp\excluded.txt` | `AFC71139234ACBD1833AE66FBAC2BFDD8936C2461004FE039A92C693374C0E8C` |
| `big.txt`                      | `3D54E6C1AA5D57CDCFC8800BE156E67F3F74AF9F7DC597F1E122C2F1EB864E46` |

Once we have the test files ready, I will now proceed to collect the baseline. All of the forensic evidence before the ransomware is actually deployed.

---

## Collecting Baseline of the system

First thing I did was turn off the real time protection of Windows Defender

![alt text](images/image2.png)

### Export all currently running processes

Then I exported all the processes currently running in a CSV file, I used this command.

```
Get-Process |
Select-Object Name, Id, Path |
Export-Csv C:\Users\victim\Desktop\baseline_before_ransomware_encryption\processes-before.csv -NoTypeInformation
```

`processes-before.csv` includes the list of all the processes currently running in the system.


### Collect registry hives

Next, I collected all the registry hives from powershell

Command: `reg save HKLM\REGISTRY_NAME C:\PATH_TO_EXPORTED_FILE\SYSTEM.hiv /y`

```
PS C:\Users\victim\Desktop\baseline_before_ransomware_encryption> reg save HKLM\SYSTEM SYSTEM.hiv /y
The operation completed successfully.

PS C:\Users\victim\Desktop\baseline_before_ransomware_encryption> reg save HKLM\SOFTWARE SOFTWARE.hiv /y
The operation completed successfully.

PS C:\Users\victim\Desktop\baseline_before_ransomware_encryption> reg save HKLM\SAM SAM.hiv /y
The operation completed successfully.

PS C:\Users\victim\Desktop\baseline_before_ransomware_encryption> reg save HKLM\SECURITY SECURITY.hiv /y
The operation completed successfully.
```

Now we have four files, `SYSTEM.hiv`, `SOFTWARE.hiv`, `SAM.hiv`, `SECURITY.hiv` which stores all the four registry hives.

These are HKLM Registry Hives: Which means these are Hkey-Local-Machine or system wide configuration registry hives.

Next we will save the HKCU Registry hives. These are Hkey-current-user or user configuration registry hives. Our current user is `victim` which is also the Local Administrator of the system

Command: `reg save HKCU C:\PATH_TO_EXPORTED_FILE\NTUSER.hiv /y`

```
PS C:\Users\victim\Desktop\baseline_before_ransomware_encryption> reg save HKCU NTUSER.hiv /y
The operation completed successfully.
```

To verify integrity later I will take hashes of each file

```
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

![alt text](images/image3.png)

| Registry Hive  | SHA-256 Hash                                                       |
| -------------- | ------------------------------------------------------------------ |
| `NTUSER.hiv`   | `266D511521F60B52949AF3D688FF15189BB9017AF50A2EABD6B8598ECD9A6A03` |
| `SAM.hiv`      | `1849444787F09536DC698BAB8400CCCA024AD8850F1AE097B349BDAE9C842DA3` |
| `SECURITY.hiv` | `47743E351FE1A668E1B5A32F9A276C243A466D28C64CF2118FC89831A43E1E67` |
| `SOFTWARE.hiv` | `DD7CF5B2F12F11626C4043CCD75574B6C84C109FBF7AF68E63CC0CCAADC090F4` |
| `SYSTEM.hiv`   | `D82D19C2A88A89557A7224F0BC063125231DC515045A44515619D4A8C78AD1DE` |

### Filesystem baselining

Next I will collect all the filesystem contents, which includes filenames, Length, Last write time and SHA256Hash
Store it as a csv file

First command:

```
Get-ChildItem "C:\" -Recurse -Force -File -ErrorAction SilentlyContinue |
Select-Object FullName, Length, Attributes, CreationTime, LastWriteTime, LastAccessTime |
Export-Csv "C:\Users\victim\Desktop\baseline_before_ransomware_encryption\fs-full-metadata-before.csv" -NoTypeInformation
```

Second command:

```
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

### Zip and transfer files from VM to host

We now have the whole baseline ready

```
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

![alt text](images/image4.png)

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

Zip the directory

```
PS C:\Users\victim\Desktop> Compress-Archive -Path .\baseline_before_ransomware_encryption\ -DestinationPath .\baseline_before_ransomware_encryption.zip
PS C:\Users\victim\Desktop> (Get-FileHash .\baseline_before_ransomware_encryption.zip).Hash
223021404631B8404E80F2CA468227AF498B2910B925E62FFF9F9E304AAE12D4
```

I transferred `baseline_before_ransomware_encryption.zip` file to my linux host

```
python3 -m uploadserver 8000
```
```
curl.exe -X POST -F "files=@C:\Users\victim\Desktop\baseline_before_ransomware_encryption.zip" http://172.16.19.1:8000/upload
```

On my host:
```
(03/12 18:42) >_ sha256sum baseline_before_ransomware_encryption.zip
223021404631b8404e80f2ca468227af498b2910b925e62fff9f9e304aae12d4  baseline_before_ransomware_encryption.zip
```

Integrity verified

---

## Dynamic Analysis Setup

```
PS C:\Users\victim\Desktop> Invoke-WebRequest -Uri "http://172.16.19.1:8000/Ransomware.Jigsaw/jigsaw.exe" -OutFile .\jigsaw.exe
PS C:\Users\victim\Desktop> dir
Mode                 LastWriteTime         Length Name
----                 -------------         ------ ----
-a----        03-12-2026     19:21         290304 jigsaw.exe
```

```
PS C:\Windows\Jigsaw> Invoke-WebRequest -Uri "http://172.16.19.1:8000/fakenet.exe" -OutFile .\fakenet.exe
PS C:\Windows\Jigsaw> Invoke-WebRequest -Uri "http://172.16.19.1:8000/winpmem.exe" -OutFile .\winpmem.exe
PS C:\Windows\Jigsaw> dir
Mode                 LastWriteTime         Length Name
----                 -------------         ------ ----
-a----        03-12-2026     19:18        8182856 fakenet.exe
-a----        03-12-2026     19:18        5257728 winpmem.exe
```

Used Group Policy Editor to disable Microsoft Defender

Transferred the Ransomware to the windows virtual machine.

I observed in the properties of the Ransomware Binary:

<img src="images/image5.png" width="40%">

The ransomware's description read `firefox`

<img src="images/image6.png" width="50%">

Size: 283 KB
Type: executable

<img src="images/image7.png" width="50%">

Product Name: firefox
Original Filename: BitcoinBlackmailer.exe

### Launching Fakenet and recording time

I launched fakenet-ng with the command:
`.\fakenet.exe -l C:\Windows\Jigsaw\evidence-after\fakenet\fakenet.log`

![alt text](images/image8.png)

This records all kinds of network connections that the ransomware tries to make.

I then launched the transcript, this records all the commands I put, for logging. Command:

`Start-Transcript -Path C:\Windows\Jigsaw\evidence-after\transcript.log`

![alt text](images/image9.png)

Ransomware Launch Time was around:

```
PS C:\Users\victim> Get-Date -Format o
2026-12-04T16:03:18.8326926+05:30
```

### Launching the ransomware

I get Unknown Publisher warnings twice

Once for jigsaw.exe

![alt text](images/image10.png)

The ransomware launches another process
`\AppData\Local\Drpbx\drpbx.exe`

![alt text](images/image11.png)

Next, I get this message:

![alt text](images/image12.png)

To check if the ransomware is running, I run the following command

`Get-Process jigsaw,drpbx,firefox -ErrorAction SilentlyContinue | Format-Table Id,Name,Path`

And I get a confirmed output

![alt text](images/image13.png)

the drpbx.exe process with pid=884 has launched.

### First Look at the Ransomware

Billy the Puppet from the horror movie franchise Saw appears on the screen. Inside a window that I cannot minimize, only resize.

![alt text](images/image14.png)

### Aquisition of Evidence

Immediately, I ran a ram dump using winpmem

`.\winpmem.exe acquire --progress C:\Windows\Jigsaw\evidence-after\jigsaw-memory.mem`

![alt text](images/image15.png)

![alt text](images/image16.png)


This ransomware makes a EncryptedFileList.txt after it encrypts all the files.

`while (-not (Test-Path C:\Users\victim\AppData\Roaming\System32Work\EncryptedFileList.txt)) { Start-Sleep 5 }`

![alt text](images/image17.png)

The ransomware has now encrypted all the files

I then proceeded to collect the files that I created at the start

- `document.txt`
- `upper.TXT` 
- `mylogs.log`
- `C:\Windows\Temp\excluded.txt` 
- `big.txt`

![alt text](images/image18.png)

I tried the take the hashes of all of these files

![alt text](images/image19.png)

document.txt was encrypted and it's extension was changed from document.txt to document.txt.fun

I took the hashes of all the files above

![alt text](images/image20.png)

| File | Previous SHA-256 Hash | New SHA-256 Hash | Verdict |
|---|---|---|---|
| `document.txt` | `1833C99BC48B404B3EFF83898F3AA9DC1744E0244E68AAA5E62058BF115F8B82` | `6B1C0E89C721C4F1A53E4AFC4D4711E9F4B3CB9F3ED24032586ECC7585505E31` | Changed |
| `upper.TXT` | `6021FFF75D753E5491810E7E49AB6499FBE0F6ED7CD66925A802A6DDB02881C3` | `6021FFF75D753E5491810E7E49AB6499FBE0F6ED7CD66925A802A6DDB02881C3` | Not changed |
| `mylogs.log` | `FD37AF6E2E8C87D4718CF75C34658C9FA19E68BF449847E0FA78B8D01CC5FC89` | `FD37AF6E2E8C87D4718CF75C34658C9FA19E68BF449847E0FA78B8D01CC5FC89` | Not changed |
| `C:\Windows\Temp\excluded.txt` | `AFC71139234ACBD1833AE66FBAC2BFDD8936C2461004FE039A92C693374C0E8C` | `AFC71139234ACBD1833AE66FBAC2BFDD8936C2461004FE039A92C693374C0E8C` | Not changed |
| `big.txt` | `3D54E6C1AA5D57CDCFC8800BE156E67F3F74AF9F7DC597F1E122C2F1EB864E46` | `3D54E6C1AA5D57CDCFC8800BE156E67F3F74AF9F7DC597F1E122C2F1EB864E46` | Not changed |

Result:
- 1 file changed: document.txt
- 4 files remained unchanged.
- The SHA-256 hash of document.txt is different, indicating that its contents changed.

so only document.txt changed to document.txt.fun

I saved all the registery

![alt text](images/image21.png)

Saved ransomware's own artifacts and files

![alt text](images/image22.png)

Took filesystem hashes

![alt text](images/image23.png)

Stopped fakenet and saved it's files

![alt text](images/image24.png)

Started uploadserver on my host machine

![alt text](images/image25.png)

Zipped the evidences and transferred to host

![alt text](images/image26.png)

![alt text](images/image27.png)

Recived both files on my host system and verified their integrity

![alt text](images/image28.png)

```
PS C:\Windows\Jigsaw> Get-FileHash C:\Windows\Jigsaw\after-evidence.zip,C:\Windows\Jigsaw\evidence-after\jigsaw-memory.mem -Algorithm SHA256 | Select-Object Hash,Path

Hash                                                             Path
----                                                             ----
B6800E2979E9199487CA5BFE1DB785AFA2844B3D14FBB10B97760EFB13D51A34 C:\Windows\Jigsaw\after-evidence.zip
D6965495494010AAD1FDEEA3D85BFDA736CB6D3AF05A6DE23F4926AAC4E62FA6 C:\Windows\Jigsaw\evidence-after\jigsaw-memory.mem
```

```
(04/12 16:37) >_ sha256sum /home/indra/Projects/Jigsaw_ransomware_investigation/after-evidence.zip
b6800e2979e9199487ca5bfe1db785afa2844b3d14fbb10b97760efb13d51a34  /home/indra/Projects/Jigsaw_ransomware_investigation/after-evidence.zip
(04/12 16:37) >_ sha256sum /home/indra/Projects/Jigsaw_ransomware_investigation/jigsaw-memory.mem
d6965495494010aad1fdeea3d85bfda736cb6d3af05a6de23f4926aac4e62fa6  /home/indra/Projects/Jigsaw_ransomware_investigation/jigsaw-memory.mem
```

Both of them match, Integrity verified. I will later analyse these files.

### Exploring more aspects of the ransomware

Clicking the `view encrypted files` button launches a window which displays the list of all the files encrypted by the ransomware

![alt text](images/image29.png)

Clicking on `I made a payment now give me back my files` gives a DNS error, the address it looks for is not reachable

![alt text](images/image30.png)

I looked up the request it made on fakenet

![alt text](images/image31.png)

it made a GET request to btc[.]blockr[.]io to an api /api/v1/coin/info

The domain does not exist now, since jigsaw is from 2016

The malware encrypted files in .fun extension

![alt text](images/image32.png)

In the task manager the process appears as firefox

![alt text](images/image33.png)

I clicked on end task, It gave me a message box with a warning

![alt text](images/image34.png)

Once I clicked OK, the task ended

![alt text](images/image35.png)

But the files remained encrypted, there is no direct way to decrypt them

![alt text](images/image36.png)

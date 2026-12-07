[![](https://img.shields.io/static/v1?label=Sponsor&message=%E2%9D%A4&logo=GitHub&color=%23fe8e86)](https://github.com/sponsors/racitup)

# OpenMPPS - The python Vehicle ECU Programming & Diagnostics Framework

A framework that lets you use and build upon your existing MPPS tool.

- Use your existing MPPS cable to access CAN and K-Line networks
- Use your existing MPPS ECU Read/Write drivers
- Provides a python API for new ECU Read/Write drivers
- Add new OBD cables to the framework
- Share your ECU binaries for others to use (at their own risk)
- CAN/KLine tracing and decoding
- Supports UDS, ISTO-TP, VW TP 2.0 and KWP2000
- File checksums
- Read/Clear DTCs
- Read DIDs

### IMPORTANT Disclaimer

This software could erase or otherwise corrupt your vehicle ECU's software causing your vehicle to
malfunction, be unsafe or become completely unusable. This damage may be irreversible.

Changing your vehicle software may also breach laws in your country - please check.

The author and wider community bears no liability for any damage caused or laws breached through
the use of this software.

Use this software and the files distributed at your own risk.


### TODO

- Support other cables, specifically CANable Candlelight via SocketCAN
- Implement network sniffer & decoder
- Port all ECU routines to python
- Automatically Scan and Characterise networks and ECUs
- Extract the MPPS Cable bootloader code
- Decodes using OpenDBC data format definitions
- Create and save new DBCs to OpenDBC
- Better support for reading DIDs and DTCs
- I/O Control
- Live Data Graphing


## Requirements

- An MPPS license and cable (V18-style cable recommended)
- Windows (tested on Windows 10)
- [python 32-bit >=3.10](https://www.python.org/downloads/)
- upx: `winget install -e --id UPX.UPX`
- [git](https://git-scm.com/install/windows)
- [zig](https://ziglang.org) (only for compiling a new cable dll)

This software is currently tied to Windows & python 32bit due to the dll required for the MPPS cable.


## Installation

1. Install the requirements above
2. `git clone https://github.com/racitup/openmpps.git`
3. From an Administrator command prompt: `cd openmpps`
4. `Install.bat` - moves the clone to Program Files and installs a desktop shortcut
5. `Setup.bat` - to unpack existing MPPS installation DLLs into openmpps

You can specify a path to Setup.bat if there's a specific MPPS install you want to import, e.g. `C:\MPPS_V22` (V22 currently non-functional)


## MPPS Version Compatibility

| Version | DLL Extraction Supported | Cable Supported | Notes |
|---|---|---|---|
| V18 | :white_check_mark: Yes | :white_check_mark: Yes | Original tested version |
| V22 | :x: No | :x: No | Work in-progress |


### Interesting Findings

MPPS V18 and V22 are obfuscated with Obsidium which unpacks the MPPS executable, stores the decryption keys and
detects most attempts to breakpoint and debug the executable. The dll unpack and loaders are also custom.

The Drv and ini files first need to be RC4 decrypted, then decompressed before being loaded into the executable.
The Check dlls are just UPX compressed (in V18 anyway) but appear to be legacy code. Most checksum correction is
done in the ECU Drvs (in the Drives directory) pre-write. Drv files are Windows dlls that are loaded as necessary.

V18 supported three types of cable using the Ap0x.Drv files. V22 only supports the Ap03 type cable shipped with V22.
MPPS checks a compatible cable exists and is valid before it will start.
The decompression in V18 is aPLib aPsafe, in V22 it is zlib 1.2.8 deflate level 9.

MPPS V18 uses the same key for all the RC4 decryption. V22 work is still in progress.

Each Drv dll basically implements the ECU identify(), read() and write() routines by calling through MPPS to the cable.
Each cable dll implements the same API which covers both CAN and KLine networks.
MPPS is mainly just a GUI wrapper to load the correct dlls according to the DataBase.ini ECU/dll list.


### Motivation

I purchased MPPS V18 to be able to tune a Suzuki Swift engine ECU: Marelli MJD 8DS on a Fiat multijet 1.3 diesel engine.
It turned out that this ECU was not supported, but a Fiat Marelli 8F3 and 8DF was supported and had the same hardware and pinout.
So with the logic "it must be pretty similar to the 8DF or 8F3, surely?" and the infamous thought: "how hard can it be?"
I set about adding 8DS support.

A lot of credit goes to Claude Code, Anthropic, ghidra and Laurie Wired for the mcp server without which this would
have taken many months, but was knocked over in a matter of weeks. The difficult bit wasn't really reverse-engineering MPPS,
and writing OpenMPPS, it was adding the 8DS support.
AI works very well with a substantial quantity of input, a large context window and experienced guidance.

It would have been fairly easy to pack an ECU dll for MPPS V18 itself once the protocols were known,
but I figured the network-level CAN tracing and flexibility of python warranted making the framework.
Now we have a good basis to develop a full-blown open vehicle network framework.

Although the Marelli 8-series ECUs share a codebase, the network design, diagnostics and programming routines
appear to be specific to Suzuki and do not match Fiat at all. Therefore adding support meant reverse-engineering
a purchased original 8DS ECU firmware. Even that wasn't straight-forward, but Claude and I eventually cracked the required
read and write protocols, security algorithms and checksums. This turned out to be easier than finding the correct serial
console PCB pads on the ECU board!

I also contacted a number of tuning companies to do the work but they couldn't offer what I wanted. I wanted to
retain a copy of the original ECU Firmware to restore it to factory state if necessary. It turns out most tuning companies
are 'slaves' to a few 'master' tuning centres. For example, most will have a KESS3 slave subscription which allows them to
read and write to an ECU, but the files are stored encrypted and I believe tied to their hardware. The file is sent to their
'master' partner who will be able to decrypt the ECU firmware, work on it in WinOLS (or similar) to prepare the tune, then
send it back to be written to your ECU encrypted. Therefore most tuning outlets might have the dyno and tools to log engine
parameters to inform a tune, but the hard work is generally done elsewhere. The typical fee for an ECU tune file at time of
writing (December 2026) is £250 (GBP) including the read/write.

Then came the tune. Claude was able to understand the actual engine routines and trace the particular calibration data
I was looking for given the DTC codes for the feature. ECUs seem to be fairly standardised
(apparently most have copied Bosch's basic model) but also complex and flexible.
Think of the codebase as a comprehensive framework which is customised and tuned for each application,
but all functionality is there. So it means there are various switches, maps and features that can be modified as required.

I eventually found I only had to change a single 16bit value to do what was needed, and it worked!

I was however surprised when doing research on developing tunes and maps that most of it seems to be done by experience and
trial and error rather than tying changes back to the ECU operating software. The process appears to be as follows:

- Identify the map size and data types by knowledge of the manufacturer software, experience and logged data
- Look at the axis values and map values and shapes and use educated guesswork for what it relates to
- Compile a set of maps that relate to your tuning goal with experience of how the ECU manages the engine
- Change the maps, test and log data to see if it does what you hoped

I now want to do similar work to a Bosch EDC17C49 which apparently is supported by MPPS V22.


### Cables

Having looked at online PCB pictures it seems:

1. Unable to determine when the 1st generation ended (Ap01.Drv), presumably all MPPS cables supported KLine and CAN from V1 (any more info, open an issue)
2. V21 is a slightly modified design of V18, so I would expect them to have very similar features. Apparently 2nd generation (V18 cable uses Ap02.Drv)
3. V22 is a complete redesign and is called the 3rd generation (also matches the Ap03.Drv numbering)


### Sharing Firmware

I have started another repository for [ECU firmware](https://github.com/racitup/ecu-firmware) for people to share their files.
From this it should become more and more easy to add python drivers for different ECUs to the framework and share tunes.

Please share your vehicle ECU originals which should be a good resource for people wanting to restore factory operation.

Please make sure you have the copyright for the files you upload!


### Sponsored Work

Should you wish to tune your own unsupported car or want certain features added to OpenMPPS as paid work, feel free to
open an issue here on [GitHub Issues](https://github.com/racitup/openmpps/issues) or click the [Sponsor](https://github.com/sponsors/racitup)
button at the top, I'll consider it and hopefully we can figure something out.


## Usage

Run `OpenMPPS.bat`

Some UI tips:

- Select a cable (the Sim cables are an incomplete abandoned attempt)
- Select a source (IOTerminal also abandoned)
- Select a Trace Level (some reads are done in single frames, not ISOTP, selecting Info here will speed things up. Can be changed mid-transfer)
- Select a Make, Model and ECU
- Try Identify and see if the info makes sense
- Try Read

## ECU Support

### OpenMPPS Python

| Driver Name | Identify | Full Read | Calibration Write | Notes |
|---|---|---|---|---|
| F011 | :white_check_mark: Yes | :white_check_mark: Yes | :white_check_mark: Yes | Reimplementation of MPPS driver |
| Suzuki_Marelli_8DS | :white_check_mark: Yes | :white_check_mark: Yes | :white_check_mark: Yes | Read sets a persistent flag to enable calibration writes - do read first! |

### MPPS V18 DLLs

| Driver Name | ECU (Make & Model) | Connection | Make |
|---|---|---|---|
| A001 | Bosch EDC15, Bosch EDC15C, Bosch EDC15VM+ | KLine | Audi, Ford, Seat, Skoda, Volkswagen, Volkswagen Marine |
| A002 | Bosch EDC16U1, Bosch EDC16U34, Bosch EDC16U31, Bosch EDC16U31-3.1 | CAN, KLine | Audi, Seat, Skoda, Volkswagen |
| A003 | Bosch EDC16CP, Bosch EDC16U34, Bosch EDC16U31 | CAN, KLine | Audi, Volkswagen |
| A004 | Bosch ME7.1, Bosch ME7.5 | KLine | Audi, Seat, Skoda, Volkswagen |
| A005 | Bosch ME7.1.1 | KLine | Audi, Volkswagen |
| A006 | Bosch MED9.5.10 | CAN, KLine | Audi, Seat, Skoda, Volkswagen |
| A007 | Bosch MED9.1 | CAN | Audi, Seat, Skoda, Volkswagen |
| A008 | Bosch M5.92 | KLine | Audi, Seat, Skoda, Volkswagen |
| A009 | Bosch MED9.1.2, Bosch MED9.1, Bosch MED9.1.3 | CAN | Audi, Volkswagen |
| A010 | Bosch MED9.1.2, Bosch MED9.1, Bosch MED9.1.3 | CAN | Audi |
| A011 | Siemens PPD 1.X | CAN, KLine | Audi, Seat, Skoda, Volkswagen |
| A012 | Bosch EDC17 X, Bosch EDC17CP14 | CAN | Audi, Seat, Skoda, Volkswagen |
| A013 | Bosch EDC17 X, Bosch EDC17CP04 | CAN | Audi, Seat, Skoda, Volkswagen |
| A014 | Bosch ME7.1.1 | CAN | Audi, Volkswagen |
| A015 | Bosch ME7.5, Bosch ME7.1 | KLine | Audi, Skoda, Volkswagen |
| A016 | Bosch MED17.5.5, Bosch MED17 X | CAN | Audi, Seat, Skoda, Volkswagen |
| A017 | Bosch MED17 X | CAN | Audi, Seat, Skoda, Volkswagen |
| A018 | Bosch MED9.1 | CAN | Audi |
| A019 | Siemens Simos Pcr2.x | CAN | Audi, Seat, Skoda, Volkswagen |
| A021 | Bosch EDC17/MED17 Tricore | CAN | Generic |
| A022 | Siemens Simos 8.2 | CAN | Audi |
| A023 | Siemens Simos 8.4 | CAN | Audi |
| A024 | Siemens Simos 8.5 | CAN | Audi |
| A025 | Bosch EDC17C46 | CAN | Audi, Seat, Skoda, Volkswagen |
| Al02 | Bosch MED7.6.1 | KLine | Alfa Romeo |
| Al03 | Bosch ME2.1 | KLine | Alfa Romeo |
| B001 | Bosch M5.2, Bosch M5.2.1, Siemens MS41, Siemens MS42, Siemens MS43, Siemens MSS50, Siemens MSS54, Bosch DDE3.0, Siemens MSS52 | KLine | BMW |
| B002 | Bosch DDE4.0 | KLine | BMW, Land Rover, MG, Mini, Rover |
| B003 | Bosch ME7.2 | KLine | BMW, Land Rover |
| B004 | Bosch EDC16C35, Bosch EDC16C31 | CAN, KLine | BMW, Mini |
| B005 | Bosch EDC16C35 | CAN, KLine | BMW |
| BM01 | Siemens EMS 2 | KLine | Mini |
| C001 | Bosch EDC15C2, Bosch EDC5C2 | KLine | Citroen, Fiat, Lancia, Peugeot, Suzuki |
| C002 | Bosch EDC16C3 | KLine | Citroen, Peugeot |
| C003 | Delphi DDCR | KLine | Citroen |
| CR01 | Bosch EDC15C2 | KLine | Chrysler, Jeep |
| CR02 | Bosch EDC16C2-9, Bosch EDC16C2-C2 | CAN, KLine | Chrysler, Jeep |
| CR04 | Bosch EDC16U31 | CAN | Chrysler, Jeep |
| CV01 | Bosch EDC16C39 | CAN | Chevrolet, Peugeot |
| CV02 | Bosch EDC16C39 | CAN | Chevrolet |
| D001 | Marelli 59M/5AM | KLine | Ducati |
| EE02 | Bosch EDC15X E2p | KLine | Generic |
| EE03 | Bosch ME7XX E2p | KLine | Generic |
| EE04 | Bosch MED7.1.1 E2p | KLine | Generic |
| EE05 | Bosch MED7.6.2 E2p, Bosch MED7.6.1 E2p | KLine | Generic |
| EE06 | Bosch ME7.6.10 E2p | KLine | Generic |
| EE07 | Bosch ME7.2.3 Hybrid E2p | KLine | Generic |
| EE08 | Siemens SID 801/801A E2p | KLine | Generic |
| EE09 | Siemens SID 804 E2p | KLine | Generic |
| EE10 | Siemens SID 801/801A E2p | KLine | Generic |
| F001 | Bosch M1.5.5 | KLine | Alfa Romeo, Fiat |
| F002 | Bosch EDC15C5, Bosch EDC15C7, Bosch EDC15C, Bosch EDC15C7-2.13 | KLine | Alfa Romeo, Citroen, Fiat, Lancia, Peugeot |
| F003 | Bosch ME7.3.1, Bosch ME3.1, Bosch ME7.H4 | KLine | Alfa Romeo, Fiat, Lancia |
| F004 | Bosch EDC16C8, Bosch EDC16C9, Bosch EDC16C39, Bosch EDC16C | KLine | Alfa Romeo, Fiat, Lancia |
| F005 | Marelli Multijet 6JF, Marelli Multijet | KLine | Fiat, Lancia |
| F006 | Marelli IAW 59F, Marelli IAW 49F, Marelli IAW 4EF, Marelli IAW 5NF | KLine | Fiat |
| F007 | Marelli Multijet 6SF, Marelli Multijet 6F3, Marelli Multijet MJD8DF | CAN | Alfa Romeo, Fiat |
| F008 | Marelli 5SF3.M1/M2 | CAN | Fiat |
| F009 | Bosch ME7.9.10, Bosch ME7.6.3 | CAN | Alfa Romeo, Fiat |
| F010 | Marelli Multijet MJD8F2/3, Marelli Multijet MJD8DF | KLine | Fiat, Lancia |
| F011 | Marelli Multijet MJD8F2/3 | CAN | Alfa Romeo, Fiat, Lancia |
| F012 | Marelli Multijet MJD8F2/3 | KLine | Fiat, Lancia |
| F013 | Marelli 5SF8/9 | CAN | Fiat |
| F014 | Bosch EDC16C39 | KLine | Fiat, Suzuki |
| F015 | Marelli Multijet 6F3 | KLine | Fiat, Lancia |
| F016 | Bosch EDC16C39 | KLine | Fiat |
| F017 | Bosch EDC16C39-5.5, Bosch EDC16C39 | CAN | Alfa Romeo, Fiat, Lancia |
| F018 | Marelli MJD8GA, Marelli TwinAir MJD8GSF | CAN | Alfa Romeo, Fiat |
| F019 | Marelli IAW 5SF8 | KLine | Fiat, Lancia |
| F020 | Marelli IAW 5SF3 | KLine | Fiat, Lancia |
| F021 | Marelli IAW MM9 | CAN | Fiat |
| F022 | Marelli TwinAir MJD8GSW | CAN | Fiat |
| FO01 | Bosch EDC16C3, Bosch EDC16C34, Bosch EDC16C34-5, Bosch EDC16C34-2 | CAN, KLine | Ford, Mazda |
| FO02 | Bosch ME9.0 | CAN | Ford |
| FO03 | Siemens SID 206 | CAN | Ford |
| FO04 | Siemens SID 206 | CAN | Ford |
| FO05 | Siemens SID 802/804 | CAN | Ford |
| FO06 | Siemens SID 206 | CAN | Ford |
| FO07 | Delphi DCM 3.5 | CAN | Ford |
| FO08 | Siemens SID 803 | CAN | Ford |
| FO09 | Marelli Multijet 6F3 | CAN | Ford |
| FO10 | Siemens SID 803A-83M | CAN | Ford |
| G001 | Bosch ME7.3H4, Bosch ME7.XX 512Kb | KLine | Ferrari, Generic |
| G002 | Bosch ME7.XX 1Mb, Bosch ME7.0 | KLine | Generic, Volvo |
| G003 | Multi ST10F273, Multi ST10F275, Multi ST10F296 | KLine | Generic |
| G004 | Multi ST10F272, Multi ST10F280 | KLine | Generic |
| G005 | Bosch EDC15P/EDC15V (VAG) | KLine | Generic |
| G006 | Bosch EDC15CX | KLine | Generic |
| G007 | Multi ST10F168 | KLine | Generic |
| G008 | Multi ST10F269 | KLine | Generic |
| G009 | Bosch ST10F296 (1024Kb) | KLine | Generic |
| G010 | Bosch ME2.1 256Kb | KLine | Generic |
| G011 | Sagem S2000 (C167/ST10) | KLine | Generic |
| G012 | Delphi DDCR (C167/ST10), Siemens EMS3132 C167 | KLine | Generic |
| G013 | Siemens SID 801/801A (C167/ST10), Siemens DMEEMS2 (C167/ST10) | KLine | Generic |
| G014 | Bosch ST10F296 (832Kb + 1024Kb) | KLine | Generic |
| G015 | Siemens SIM4LE/SIM4SE (C167/ST10) | KLine | Generic |
| G016 | Siemens SIM4LKE (C167/ST10) | KLine | Generic |
| G017 | Siemens MS42/MS43 (C167/ST10) | KLine | Generic |
| H001 | Bosch EDC15C7 | KLine | Honda |
| H002 | Bosch EDC16C7, Bosch EDC16C2-4 | KLine | Honda |
| H003 | Bosch EDC16C2-4.50 | KLine | Honda |
| HU01 | Bosch EDC15C2 | KLine | Hyundai, Kia |
| I001 | Bosch EDC7 | KLine | Iveco |
| I002 | Bosch EDC16C39 | KLine | Iveco |
| J001 | Siemens SID 204 | CAN | Jaguar |
| Ki01 | Bosch EDC16C39 | KLine | Hyundai, Kia |
| KT01 | Bosch MED9.1 | CAN | KTM |
| LT01 | Bosch EDC16C39, Bosch EDC16C9 | KLine | London Taxis International |
| M001 | Bosch EDC16CP31, Bosch EDC15C6, Bosch EDC15C2, Bosch EDC15C5 | CAN, KLine | Jeep, Mercedes |
| M002 | Bosch EDC16CP31-8, Bosch EDC16CP31, Bosch EDC16C2/3/4, Bosch EDC16C31, Bosch EDC16C32 | CAN, KLine | Chrysler, Jeep, Mercedes |
| M003 | Bosch ME2.8 | KLine | Mercedes |
| M004 | Siemens SIM4SE, Siemens SIM4LE | KLine | Mercedes |
| M005 | Siemens SIM4LKE | KLine | Mercedes |
| M006 | Bosch ME2.1 | KLine | Mercedes |
| M007 | Bosch ME9.7 | CAN | Mercedes |
| MT01 | Denso 4D56/4M41 | CAN | Mitsubishi |
| MZ01 | Denso RF7K/RF8K, Denso RFAR/RFYG | CAN | Mazda |
| MZ02 | Denso RF8G, Denso R2AB | CAN | Mazda |
| MZ03 | Denso R2AB, Denso R2AX | CAN | Mazda |
| N001 | Bosch EDC15C2 | KLine | Nissan |
| N002 | Bosch EDC16CP33 | CAN, KLine | Nissan, Renault |
| N003 | Bosch Nozzle Codes | CAN, KLine | Nissan, Renault |
| O001 | Delco GM PT, Delco Multec, Siemens Simtec, Siemens Simtec 70, Siemens Simtec 90, Bosch EDC15M, Bosch M2.8.3, Bosch M1.5.5, Delco LVP4, Delco LVP11 | KLine | Holden, Isuzu, Opel, Saab, Vauxhall |
| O002 | Marelli Multijet 6JO, Marelli Multijet | KLine | Opel, Suzuki, Vauxhall |
| O004 | Bosch EDC16C9, Bosch EDC16C39 | CAN | Holden, Opel, Saab, Vauxhall |
| O005 | Bosch ME7.6.2 | CAN | Opel, Vauxhall |
| O006 | Marelli MJD 602/3 | CAN | Opel, Suzuki, Vauxhall |
| O007 | Marelli MJD 602, Marelli MJD 602/3 | KLine | Opel, Vauxhall |
| O008 | Bosch ME1.5.5, Bosch M1.5.5 | KLine | Opel, Vauxhall |
| O010 | Denso AX36 CAN | CAN | Opel, Vauxhall |
| O011 | Bosch PSG16 | CAN | Holden, Opel, Vauxhall |
| O012 | Denso LRDX Hybrid | CAN | Opel, Vauxhall |
| O013 | Denso MFDX CAN, Denso AP47 CAN | CAN | Opel, Vauxhall |
| P001 | Bosch EDC16C34, Bosch EDC16CP39 | CAN, KLine | Citroen, Lancia, Peugeot |
| P002 | Bosch MP7.4.4 | KLine | Citroen, Peugeot |
| P003 | Marelli 6LPA | KLine | Citroen, Peugeot |
| P004 | Siemens SID 803A | CAN, KLine | Citroen, Fiat, Peugeot |
| P005 | Siemens SID 801/801A | KLine | Citroen, Peugeot |
| P006 | Siemens SID 803 | KLine | Peugeot |
| P007 | Bosch MED17.4 | CAN | Peugeot |
| P010 | Delphi DCM 3.5 | CAN | Citroen, Peugeot |
| P011 | Siemens SID 804 | KLine | Citroen, Peugeot |
| PS01 | Bosch ME7.1.1 | KLine | Porsche |
| PS02 | Bosch M5.2.2 | KLine | Porsche |
| PS03 | Bosch ME7.8.4 | KLine | Porsche |
| PS04 | Bosch ME7.8.4 | KLine | Porsche |
| PS05 | Bosch ME7.8.1, Bosch ME7.8.2 | CAN, KLine | Porsche |
| PS06 | Bosch ME7.8.2 | CAN, KLine | Porsche |
| R001 | Delphi DDCR | KLine | Renault |
| R002 | Bosch EDC15C3, Bosch EDC15C13, Bosch EDC15C2 | KLine | Mitsubishi, Nissan, Opel, Renault, Vauxhall, Volvo |
| R003 | Sagem S3000 | CAN, KLine | Renault |
| R004 | Continental EMS3130 | CAN | Renault |
| R005 | Bosch EDC16CP33, Bosch EDC16C3 | CAN, KLine | Renault |
| R006 | Siemens Sirius 32 | CAN | Renault |
| R007 | Sagem S3000 | CAN, KLine | Renault |
| R008 | Siemens Sirius 34 | KLine | Renault |
| R009 | Siemens Sirius 32 | KLine | Renault |
| R012 | Siemens EMS3150 | CAN | Renault |
| R013 | Delphi DCM 1.2 | KLine | Renault |
| R014 | Siemens SID 305 Tricore | CAN | Nissan, Renault |
| R015 | Siemens SID 304 | CAN | Renault |
| RR01 | Lucas Mems3 | KLine | Land Rover |
| RR03 | Siemens SID 201/203/204 | CAN | Land Rover |
| RR04 | Bosch EDC16CP39 | CAN | Land Rover |
| S001 | Bosch MEG1.0, Bosch MEG1.1 | KLine | MCC-Smart |
| S002 | Bosch EDC16CP31/32 | CAN, KLine | MCC-Smart, Mitsubishi |
| S003 | Bosch EDC15C5 | KLine | MCC-Smart |
| SA01 | Saab Trionic-7 | CAN | Saab |
| SA02 | Saab Trionic-8 | CAN | Saab |
| V001 | Bosch EDC16C31 | KLine | Volvo |
| W001 | Bosch EDC16U1, Bosch EDC16U31 | CAN, KLine | Volkswagen |
| W002 | Bosch EDC16U1, Bosch EDC16U31 | CAN, KLine | Volkswagen |
| W003 | Bosch EDC16C4 | KLine | Audi |
| W004 | Bosch EDC16C4 | KLine | Audi |
| W005 | Bosch EDC16C34 | CAN, KLine | Audi |
| W006 | Bosch EDC16C34 | CAN, KLine | Audi |
| W007 | Bosch EDC16CP34-4.4 | CAN | Volkswagen |
| W008 | Bosch MED17.5.2 | CAN | Volkswagen |

## License
GNU GPLv3

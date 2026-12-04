# SkyChat

A chat logger for **Sky: Children of the Light** (NetEase PC version, China server).

Native C++ / Win32, single executable, no runtime dependencies.

## Features

- Captures in-game chat in real time (messages you send and messages from players in the same room)
- Chat bubble UI: your messages on the right, everyone else on the left
- Sender identification (UUID mapped to custom nicknames)
- Automatic text wrapping for long messages
- Export to txt with a path picker
- Load previous history from `chat.txt`
- Dark theme, native Windows window controls

## How it works

Sky's PC client runs on a custom TGC engine. The network layer uses TLS, so packet capture only yields ciphertext.

However, chat messages exist in client memory as plain UTF-8 JSON:

```json
{"type":"chat","sig":"xxx","sender_id":"<uuid>","msg":"<content>","ch":"local"}
```

The tool reads the process memory directly and extracts messages by matching the `"msg":"` pattern:

- Scans `MEM_PRIVATE` regions (chat objects live on the private heap)
- Two-tier scanning: hot pages every 200 ms, full heap every 15 s
- 8 threads running `ReadProcessMemory` in parallel, about 7 s for a 3 GB heap
- Deduplicates by message content

## Building

Requires Windows and MinGW-w64.

### 1. Get a compiler

w64devkit is recommended - portable, no installation needed:

1. Download `w64devkit-x64-*.7z.exe` from https://github.com/skeeto/w64devkit/releases
2. Extract it anywhere, for example `C:\w64devkit`
3. `C:\w64devkit\bin` will contain `g++.exe` and `windres.exe`

You can add `C:\w64devkit\bin` to `PATH`, or just call the full paths.

### 2. Compile

Run these two commands from the `src` directory.

First compile the icon resource:

```bat
windres -i app.rc -o app_res.o -I .
```

Then compile the main program:

```bat
g++ -O2 -std=c++17 -municode -mwindows ^
  -finput-charset=UTF-8 -fexec-charset=UTF-8 -fwide-exec-charset=UTF-16LE ^
  main.cpp app_res.o -o SkyChat.exe ^
  -luser32 -lgdi32 -ldwmapi -lole32 -lshell32 -lcomdlg32 ^
  -static -static-libgcc -static-libstdc++
```

If the compiler is not on PATH:

```bat
C:\w64devkit\bin\windres -i app.rc -o app_res.o -I .
C:\w64devkit\bin\g++.exe -O2 -std=c++17 -municode -mwindows -finput-charset=UTF-8 -fexec-charset=UTF-8 -fwide-exec-charset=UTF-16LE main.cpp app_res.o -o SkyChat.exe -luser32 -lgdi32 -ldwmapi -lole32 -lshell32 -lcomdlg32 -static -static-libgcc -static-libstdc++
```

### Flag reference

| Flag | Purpose |
|------|---------|
| `-O2` | Optimization level, matters for scan performance |
| `-std=c++17` | Language features used |
| `-municode` | Wide-character `wWinMain` entry point |
| `-mwindows` | GUI subsystem, no console window |
| `-finput-charset=UTF-8` | Source is UTF-8, keeps Chinese comments and literals intact |
| `-fexec-charset=UTF-8` | Narrow string literals encoded as UTF-8 |
| `-fwide-exec-charset=UTF-16LE` | Wide string literals as UTF-16LE, required by Win32 APIs |
| `-static -static-libgcc -static-libstdc++` | Static linking, produces a single self-contained exe |
| `-luser32 -lgdi32` | Windows and drawing |
| `-ldwmapi` | Dark title bar and rounded corners |
| `-lole32 -lshell32` | COM init and `ShellExecute` elevation |
| `-lcomdlg32` | Save-file dialog for export |

### 3. Run

`SkyChat.exe` needs the game running and administrator rights (the program requests UAC itself).

## Usage

1. Launch the game and enter a scene
2. Double-click `SkyChat.exe` and accept the UAC prompt
3. Click Start

On first run it creates:

- `chat.txt` - chat log
- `senders.txt` - sender mapping (you can also create it manually, see `senders.example.txt`)

### Sender mapping

`senders.txt` format:

```
12fb8e8b = me
be040e59 = PlayerA
```

Only the first 8 characters of the UUID are needed. Messages whose display name is exactly `me` render on the right in a purple bubble; everything else renders on the left.

## Repository layout

```
src/
  main.cpp        all logic (scanning + UI)
  app.rc          icon resource declaration
  app.ico         icon
  IconGen.cs      icon generator (for changing the icon)
  make_icon.ps1   PowerShell script that generates the icon
senders.example.txt
```

## Known limitations

- Only supports the NetEase PC version (process name must be `Sky.exe`)
- Only shows messages visible to this client
- Requires administrator privileges
- Antivirus software may flag it (it reads another process's memory)
- The program directory must be writable
- If a game update renames the protocol field, update `PAT_MSG` in `main.cpp`

## License

MIT

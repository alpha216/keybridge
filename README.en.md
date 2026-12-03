# KeyBridge

[한국어](README.md) · **English**

Control a Windows PC on the same network with your MacBook's keyboard and mouse.

- Push the mouse past the edge of the screen to move over to Windows.
- Mac shortcuts become Windows shortcuts. Pressing `⌘C` sends `Ctrl+C` to Windows.
- Copy and paste text and files between the two.
- Trackpad gestures and the volume and playback keys work on Windows too.
- The connection is encrypted.

> **Status:** The Windows side has been built and tested. The Mac side has been verified up to building on a real Mac and crossing over to Windows.

> **Note:** The apps' interface is in Korean only. This guide shows the Korean label next to each menu item and button, like **Allow** (`허용`).

**Contents:** [Install](#install) · [Connect](#connect) · [Usage](#usage) · [Troubleshooting](#troubleshooting) · [Limitations](#limitations) · [How it works and security](#how-it-works-and-security) · [Development](#development)

## Install

Download both files from the [latest release](https://github.com/alpha216/keybridge/releases/latest).

| Computer | Role | File |
| --- | --- | --- |
| Mac (Apple Silicon) | Shares its keyboard and mouse | `KeyBridge-mac.zip` |
| Windows PC | Is controlled | `KeyBridge.exe` |

On an Intel Mac, [build from source](#build-from-source).

### Mac

1. Unzip, move `KeyBridge.app` to `/Applications`, and open it.
2. The app is not notarized by Apple, so macOS blocks it the first time. Go to **System Settings > Privacy & Security** and click **Open Anyway**.
3. In the same section, allow **Accessibility** and **Input Monitoring**. If macOS asks for local network access, allow that too.
4. You're ready when `⌨︎` appears in the menu bar. If you see `⌨︎!`, check [Troubleshooting](#troubleshooting).

The first time it runs from `/Applications`, the app registers itself to start at login. You can turn this off in its menu.

### Windows

1. Put `KeyBridge.exe` in a folder where you want to keep it and run it. There is no installer.
2. If "Windows protected your PC" appears, click **More info > Run anyway**.

## Connect

You only need to do this once.

1. **Mac:** Click `⌨︎` in the menu bar and note the **address** (`주소`).
2. **Windows:** In the settings window, enter it as the **Mac address** (`맥 주소`) and click **Connect** (`연결`).
3. **Compare the confirmation numbers on both screens.**
4. If they match, click **Allow** (`허용`) on the Mac and **Numbers match, confirm** (`번호가 같음, 확인`) on Windows.

> [!IMPORTANT]
> Cancel if the numbers differ or the Mac shows no request window. If you allow without comparing, you can't detect a device that has slipped in between.

After that it connects without asking, and the Windows app runs in the notification area (tray). To remove a PC, open **Allowed PCs** (`허용한 PC`) in the Mac menu.

## Usage

### Switching between Mac and Windows

| To | Do this |
| --- | --- |
| Go to Windows | Push the mouse past the right edge of the Mac screen, or press `⌃⌥⌘→` |
| Return to the Mac | `⌃⌥⌘←` or `⌃⌥⌘Esc` |
| Change which edge leads to Windows | **Windows position** (`Windows 위치`) in the Mac menu: left `왼쪽`, right `오른쪽`, top `위`, bottom `아래`. Applies after restarting the app. |
| Change mouse speed | **Settings...** (`설정...`) in the Windows tray menu |

### Mac menu bar icon

| Icon | Meaning |
| --- | --- |
| `⌨︎` | Waiting for a connection |
| `⌨︎●` | Connected to Windows |
| `⌨︎→` | Controlling Windows now |
| `⌨︎!` | Permissions needed |
| `⇅` added | Transferring files |
| `↑` added | A new version is available |

### Common shortcuts

Unless a rule says otherwise, `⌘` → `Ctrl`, `⌃` → `Ctrl`, and `⌥` → `Alt`.

| Press on the Mac | On Windows |
| --- | --- |
| `⌘Tab` | Switch apps |
| `⌘Q` | Close window (`Alt+F4`) |
| `⌘M`, `⌘H` | Minimize |
| `⌘Space` | Search (`Win+S`) |
| `⌘←` / `⌘→` | Start / end of line |
| `⌥←` / `⌥→` | Move by word |
| `⌘⇧4` | Capture a region (`Win+Shift+S`) |
| `⌃⌘Q` | Lock the screen |
| `⌃↑` | Task View |
| `⌃←` / `⌃→` | Switch virtual desktops |

Terminals, browsers, and File Explorer have their own rules. For example, `⌘C` in a terminal sends `Ctrl+Shift+C`.

**To change shortcuts**, choose **Edit key mapping** (`키 매핑 편집`) in the Windows tray menu, then **Reload key mapping** (`키 매핑 다시 읽기`). All defaults are in [windows/keymap.txt](windows/keymap.txt).

### Caps Lock and Korean input

- **Tap** to toggle between Korean and English input
- **Hold for 0.4 seconds or more** for Caps Lock

The Korean/English toggle only works when the Korean input method is selected on Windows.

### Clipboard and files

- For text, copy on one side and paste on the other.
- For files and folders, **copy them, then move to the other screen** to start the transfer. Paste once it finishes. Windows shows a notification.
- Check progress or cancel from the Mac menu bar or the Windows tray menu.

### Trackpad and media keys

While you control Windows, these act on Windows:

- Multi-finger trackpad gestures (back, zoom, Task View, and so on). Your Windows settings decide what each gesture does. You can turn this off with **Send trackpad gestures to Windows** (`트랙패드 제스처를 Windows로 보내기`) in the Mac menu.
- Volume and playback keys

### Rectangle window shortcuts

The recommended shortcuts of [Rectangle](https://rectangleapp.com), a Mac window manager, also work on the active Windows window. The defaults apply even if you already have a saved key mapping.

| Mac shortcut | Windows window action |
| --- | --- |
| `⌃⌥` + arrow keys | Left / right / top / bottom half |
| `⌃⌥` + `U` / `I` / `J` / `K` | Top left / top right / bottom left / bottom right |
| `⌃⌥` + `D` / `F` / `G` | Left / center / right third |
| `⌃⌥` + `E` / `R` / `T` | Left / center / right two thirds |
| `⌃⌥Return` / `⌃⌥⇧↑` | Maximize / maximize height only |
| `⌃⌥C` / `⌃⌥Delete (⌫)` | Center / restore the previous position and size |
| `⌃⌥=` / `⌃⌥-` | Make larger / smaller by one step |
| `⌃⌥⇧←` / `⌃⌥⌘→` | Previous / next monitor |

`⌃⌥⌘←` is reserved for returning to the Mac, so use `⌃⌥⇧←` for the previous monitor. If you use custom Rectangle shortcuts on your Mac, set the same combinations in your key mapping, using the [default window rules](windows/rectangle-keymap.txt) as a reference.

### UAC prompts and the lock screen

To type into elevated windows, UAC prompts, the lock screen, or passkey dialogs, turn on **Also use on pop-ups and the lock screen...** (`팝업과 잠금 화면에서도 사용...`) in the Windows tray menu.

- This installs a Windows service, and KeyBridge then starts when you sign in to Windows.
- You need to connect to the Mac again after installing.
- Changing the Mac address, confirming the number, and editing the key mapping then require administrator rights.

> [!WARNING]
> With this on, the connected Mac can approve administrator prompts and unlock this PC. Use it only if you trust that Mac.

### Updates

Both apps check for a new release at startup and every 6 hours. When there is one, the Mac icon gains `↑` and Windows shows a notification. Choose **update and restart** (`업데이트하고 다시 시작`) in the menu.

Release builds are signed with the same certificate, so you don't have to grant Mac permissions again after updating. Mac apps you build yourself are the exception.

## Troubleshooting

| Problem | Fix |
| --- | --- |
| The Mac icon shows `⌨︎!` | Allow **Accessibility** and **Input Monitoring**. If nothing changes, restart the app. |
| Permissions stop working after you rebuild | The signature changed. Remove KeyBridge from the permission lists and allow it again. |
| Can't connect | Check that both computers are on the same network and that you entered the address and port (24900 by default) shown in the Mac menu. |
| Can't connect after removing the PC on the Mac | Open **Settings...** (`설정...`) on Windows and click **Connect** (`연결`) again. |
| Keys don't reach Windows | macOS blocks key capture while a password field on the Mac has focus. Click somewhere else. |
| Can't type into UAC or administrator windows | Turn on [pop-up and lock screen support](#uac-prompts-and-the-lock-screen). |
| Caps Lock on the Mac misbehaves after a force quit | Restart KeyBridge or reboot. |
| The Mac asks for folder access when sending files | This can happen the first time you send from Desktop, Documents, or Downloads. Allow it. |

## Limitations

- **Clipboard:** Text up to 1 MB only. Content that password managers mark as private is not sent.
- **Files:** Up to 2 GB and 20,000 items per transfer. Links, execute permissions, and modification times are not preserved. Drag and drop and image copying are not supported.
- **Trackpad gestures:** Forwarded only to Windows 11 (they use an API added in the 24H2 SDK). Otherwise they act on the Mac. Finger positions are read through a private macOS API, so a macOS update could break this.
- **Brightness and keyboard backlight keys:** These act on the Mac.

## How it works and security

### Input and connection

- Windows connects to TCP port 24900 on the Mac.
- The Mac captures input and sends raw key positions. All translation happens on Windows, which allows per-app rules and makes the Mac's input language irrelevant.
- The Mac's Caps Lock is remapped to F18 only while you control Windows, and restored when you return or quit.
- If the connection drops, all held keys are released and control returns to the Mac.

### Encryption and pairing

- Traffic is encrypted with AES-256-GCM, using an ephemeral P-256 key exchange mixed with a 256-bit key unique to each PC. The Mac creates that key and hands it over when you allow the PC.
- PCs paired before 0.6.0 keep connecting with the older 100-bit code.
- For the first connection, the PC commits to its value first, and the confirmation number is then derived from everything both sides exchanged. If someone sits in the middle, the numbers differ.
- The pairing is saved only after you allow it on the Mac and confirm it on Windows, so a device posing as your Mac can't approve itself.

### File transfer

- Files travel over a separate connection, so the cursor doesn't stutter. Both sides need version 0.3.0 or later.
- Received files are kept in these folders and deleted after 7 days:
  - Mac: `~/Library/Caches/KeyBridge/Received`
  - Windows: `%LOCALAPPDATA%\KeyBridge\Received`

### Windows service

- The SYSTEM agent handles only the Mac connection and input. The clipboard and files stay with the tray app, which runs without elevation.
- Only an administrator can change the Mac address or confirm the number, so other programs on the PC can't use the agent to click through UAC.
- With the service installed, only updates with a verified release signature are installed.

## Development

### Build from source

**Mac** (run `xcode-select --install` once first)

```bash
bash mac/install.sh   # builds, installs to /Applications, and launches
```

**Windows**

```powershell
.\windows\build.cmd
.\windows\bin\KeyBridge.exe
```

A `KeyBridge.exe` you build yourself differs from the release file, so the tray menu can't install it as a service. Install it from an administrator terminal instead:

```powershell
.\windows\bin\KeyBridge.exe --install --local
```

### Tests

```powershell
.\windows\bin\Tests.exe .\windows\keymap.txt
```

Add `real` at the end to also test input injection with the real cursor and the F24 key. On the Mac, `bash mac/build.sh` runs the self-test after building.

### Releasing a new version

1. Bump [mac/VERSION](mac/VERSION) and push.
2. Push a tag with the same number (for example, `v1.2.3`).
3. GitHub Actions builds, tests, signs, and publishes the release.

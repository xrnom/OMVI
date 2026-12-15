# OMVI — Om's Multilingual Virtual Intelligence

Two separate apps. Both answer in short, simple words, remember things from the first start, and keep your data on your own device.

| App | Folder | Runs on | AI |
|---|---|---|---|
| **OMVI PC** | `OMVI-PC` | Windows | Offline with Ollama (free, no key) or an optional Groq key |
| **OMVI Mobile** | `OMVI-Mobile` | Android, PC browser (installable web app) | On-device model, no key, no account |

## Testing versions
Go to **Releases** on this page and download the newest *OMVI testing version*: `OMVI-test.apk` (Android) or `OMVI-test.exe` (Windows). These are test builds and may have bugs; please report problems under **Issues**. Maintainers: run `Actions > Publish testing versions` to make a new one.

## OMVI PC
1. Install Python 3.11+ and run `pip install -r OMVI-PC/requirements.txt`.
2. For AI without a key, install [Ollama](https://ollama.com) and run `ollama pull qwen3:4b`.
3. Run `python OMVI-PC/OMVI.py`. First start asks you to create an owner password.
4. Do not edit `OMVI.py` after the first start. OMVI checks its own file and warns if it changed.

`Actions > Build Windows EXE` tries to make a single `OMVI.exe`. It is **experimental** (the camera and speech libraries are large) and may need changes.

## OMVI Mobile
- Web app: turn on GitHub Pages (Settings > Pages > Source: GitHub Actions). Open the link in Chrome and press **Install** / **Add to Home screen**.
- Android APK: `Actions > Build Android APK`, then download `OMVI-debug-apk`. It is a test build. For Google Play you need your own signing key and a developer account.
- On-device AI needs WebGPU (recent Chrome on a recent phone or PC). Without it, basic skills still work: tasks, notes, memory, calculator, molar mass, history, backup.

## Safety
- Memory is encrypted with a key that stays inside the device and cannot be exported. Every save is signed; if the data is changed from outside, OMVI says so and restores the last of 3 safe copies.
- Only the owner can delete memory (Settings > Delete my memory, asks twice).
- Never commit API keys, `.omvi` backups or `%LOCALAPPDATA%\OMVI` files. `.gitignore` already blocks them.
- Anonymous counter is optional and off until the user agrees. See `counter/worker.js` and `PRIVACY.md`.

License: MIT.

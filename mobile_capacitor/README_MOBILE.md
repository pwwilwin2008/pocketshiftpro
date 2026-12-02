# PocketShift — Google Play Store (.AAB) & Apple iOS App Store Release Guide

PocketShift is packaged as **two separate standalone apps** — **zero website landing page inside either installed app**:

1. **PocketShift Student** (`com.pocketshift.student`) — ₹100/Month (30-day pass)
2. **PocketShift Merchant** (`com.pocketshift.merchant`) — Year 1 Free · ₹100/Year after

High-resolution store icons (`1024x1024`, `512x512`) and splash screens (`2732x2732`) generated from the official PocketShift logo are already placed in:
- `mobile_capacitor/student_app/resources/`
- `mobile_capacitor/shopkeeper_app/resources/`

---

## 1. Sync Latest Web Code into Both Native Apps

Run from the repository root:
```bash
npm run mobile:sync
```

---

## 2. Build Signed Android App Bundles (`.aab`) for Google Play Store

### Requirements
- **Android Studio** (with Android SDK API 34+ & JDK 17)
- **Google Play Console Developer Account** ($25 one-time fee)
- **Release Signing Keystore** (`.jks` file, keep backed up securely!)

### Steps (Run for Student App, then repeat for Merchant App)
```bash
# PocketShift Student (.aab)
cd mobile_capacitor/student_app
npm install
npm run add:android          # First time only
npm run assets:generate      # Generates Android adaptive icons & splash screens from resources/
npm run sync:android
npm run open:android         # In Android Studio: Build -> Generate Signed Bundle / APK -> Android App Bundle (.aab)
```
Or build `.aab` from CLI once signing config is set in `android/app/build.gradle`:
```bash
npm run build:aab
# Output: android/app/build/outputs/bundle/release/app-release.aab
```

Repeat the exact same commands inside `mobile_capacitor/shopkeeper_app/` to produce the separate **PocketShift Merchant** `.aab` (`com.pocketshift.merchant`).

### Optional: Fast TWA `.aab` via Bubblewrap (No Native Code)
Because `/.well-known/assetlinks.json` and separate manifests (`/student/manifest.json` and `/shopkeeper/manifest.json`) are already live on your server, you can also generate Google Play `.aab` wrappers directly with Google's Bubblewrap CLI:
```bash
npm i -g @bubblewrap/cli
bubblewrap init --manifest="https://YOUR-DOMAIN/student/manifest.json"
bubblewrap build
```
Then set `ANDROID_STUDENT_SHA256` and `ANDROID_MERCHANT_SHA256` in your hosting environment variables so `/.well-known/assetlinks.json` hides the browser URL bar in Play Store TWA launches.

---

## 3. Build & Submit for Apple iOS App Store

### Requirements
- **macOS computer** with **Xcode 15+** installed
- **Apple Developer Program Membership** ($99/year)
- **App Store Connect** app records for `com.pocketshift.student` and `com.pocketshift.merchant`
- **Privacy Policy URL & Account Deletion option** (required by Apple App Review)
- **Note on Subscriptions (Guideline 3.1.1)**: Digital subscriptions sold inside an iOS App Store app (like the ₹100/month Student pass) generally must use Apple In-App Purchase (`StoreKit`), or offer web-only subscription management depending on current regional App Store rules.

### Steps (Run on macOS for Student App, then Merchant App)
```bash
cd mobile_capacitor/student_app
npm install
npm run add:ios              # First time only
npm run assets:generate      # Generates 1024x1024 AppIcon & LaunchScreen from resources/
npm run sync:ios
npm run open:ios             # Opens Xcode -> Select Team & Signing -> Product -> Archive -> Distribute to App Store Connect
```
Repeat inside `mobile_capacitor/shopkeeper_app/` for **PocketShift Merchant** (`com.pocketshift.merchant`).

Set `APPLE_TEAM_ID` in your hosting environment variables to activate `/.well-known/apple-app-site-association`.

---

## 4. Required Native Permissions

- **Android (`AndroidManifest.xml`)**:
  - `android.permission.CAMERA` (for UPI QR scanning)
  - `android.permission.INTERNET`
  - `<queries>` intents for `upi`, `tez`, `phonepe`, `paytmmp`, `bhim`
- **iOS (`Info.plist`)**:
  - `NSCameraUsageDescription`: "Camera access is used to scan UPI QR codes and upload KYC verification photos."
  - `LSApplicationQueriesSchemes`: `upi`, `tez`, `phonepe`, `paytmmp`, `bhim`

## 5. Production Backend API URL (Capacitor Builds)
Inside Capacitor native builds, point API requests to your deployed HTTPS server once via:
```js
window.psMobile.setApiBase("https://your-pocketshift-domain.com");
```

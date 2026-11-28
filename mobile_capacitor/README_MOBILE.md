# PocketShift Native Mobile Apps (iOS & Android)

Both **PocketShift Student** (`com.pocketshift.student`) and **PocketShift Merchant** (`com.pocketshift.merchant`) are pre-configured with Capacitor 6 for **iOS (Xcode)** and **Android (Android Studio)**, including:

- Interactive **D3.js 30-Day Completion Trend Line Chart** (Student Work Progress Reports)
- **₹100 / Year** (365-day annual pass) Student membership & **₹0 Free Forever** Merchant console
- **Student & Merchant UPI Wallets** with scannable NPCI UPI QR, camera/gallery `jsQR` scanner, and 12-digit UTR / Razorpay Checkout
- **₹10,000 Free Student UPI Tier** with automatic **0.20% micro-fee (₹1–₹5 cap)** above ₹10,000, and **₹0 Merchant UPI fee**
- **Download Full Audit CSV**, **Real Aadhaar/PAN/DL KYC + Verified Shield Badge**, **26-language live translation**, and **iOS/Android safe-area bottom navigation bars**

## Build & Sync Bundles

From the repository root, bundle the latest web + shared + D3 + jsQR + AI visual assets into both native `www/` directories:

```bash
node mobile_capacitor/sync_mobile_apps.mjs
```

### Student App (iOS & Android)
```bash
cd mobile_capacitor/student_app
npm install
npm run add:android   # First time only
npm run add:ios       # First time only (macOS + Xcode)
npm run sync          # Rebuilds www/ and syncs iOS + Android
npm run open:android  # Opens Android Studio
npm run open:ios      # Opens Xcode
```

### Merchant App (iOS & Android)
```bash
cd mobile_capacitor/shopkeeper_app
npm install
npm run add:android   # First time only
npm run add:ios       # First time only (macOS + Xcode)
npm run sync          # Rebuilds www/ and syncs iOS + Android
npm run open:android  # Opens Android Studio
npm run open:ios      # Opens Xcode
```

## Required Native Permissions

- **iOS (`Info.plist`)**:
  - `NSCameraUsageDescription`: Required to scan UPI QR codes.
  - `LSApplicationQueriesSchemes`: Add `upi`, `tez`, `phonepe`, `paytmmp`, `bhim` for direct UPI app handoff.
- **Android (`AndroidManifest.xml`)**:
  - `<uses-permission android:name="android.permission.CAMERA" />`
  - `<uses-permission android:name="android.permission.INTERNET" />`
  - Add `<queries>` intents for `upi`, `tez`, `phonepe`, `paytmmp`, and `bhim` schemes.

## Backend API URL Configuration (Native Builds)
When running inside Capacitor (`capacitor://localhost` or `https://localhost`), set your deployed HTTPS backend URL once via `window.psMobile.setApiBase("https://your-pocketshift-api.com")`. All `/api/*` requests route automatically via `/shared/mobile.js`.

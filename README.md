# Phishing URL Detector 🔎

A web app that uses a Random Forest machine learning model to check URLs for phishing indicators.

🌐 **Live site:** [ml-phishing-url-detector.vercel.app](https://ml-phishing-url-detector.vercel.app/)

## Features

- 🧠 ML prediction with confidence and URL details
- 🛡️ VirusTotal vendor analysis
- 🔍 Security signal breakdown
- 📊 Model and dataset insights
- 🕘 Recent scans saved in the browser

## Built with

- **Frontend:** React, Vite, Tailwind CSS, Recharts
- **Backend:** Python, FastAPI, scikit-learn
- **Model:** Random Forest, loaded from `backend/model/phishing_model.pkl`
- **Dataset:** [PhiUSIIL Phishing URL Dataset on Kaggle](https://www.kaggle.com/datasets/ndarvind/phiusiil-phishing-url-dataset)

## Run locally

Use two PowerShell terminals from the project folder.

**1. Start the backend**

```powershell
cd backend
py -m pip install -r requirements.txt
py main.py
```

The API starts at `http://localhost:8000`.

**2. Start the frontend**

```powershell
cd frontend
npm install
npm run dev
```

Open the local URL printed by Vite (usually `http://localhost:5173`).

For VirusTotal results, create `backend/.env` and add your key:

```env
VIRUSTOTAL_API_KEY=your_api_key
```

Without a key, URL prediction still works; VirusTotal analysis is unavailable.

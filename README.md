# Phishing Website Detection Using Machine Learning

An end-to-end Machine Learning AI Web Application that detects phishing websites using XGBoost classification and real-time URL feature extraction.

## Features
- **Accurate Classification:** Trained with Random Forest & XGBoost evaluating 30 URL & domain properties (97% accuracy).
- **Fast Live Extraction:** Calculates HTTP features, DOM structure lengths, and redirects efficiently.
- **Modern UI Interface:** Responsive, beautiful dark-mode glassmorphism interface.
- **RESTful API Endpoint:** The backend runs a JSON `/predict` API structure to allow integrations easily.
- **Browser Extension:** Includes a manifest V3 Chrome extension to analyze urls straight from the browser.

## Project Structure
```
/Phishing Website Detection
  ├── /dataset
  │   ├── Training Dataset.arff
  │   └── phishing.csv            (Generated)
  ├── /extension                  (Browser Extension Component)
  │   ├── manifest.json
  │   ├── popup.html
  │   └── popup.js
  ├── /static
  │   ├── style.css
  │   ├── script.js
  │   └── feature_importance.png  (Generated)
  ├── /templates
  │   └── index.html
  ├── app.py                      (Flask App/API Server)
  ├── feature_extraction.py       (Feature extractor logic)
  ├── requirements.txt            (Project dependencies)
  ├── phishing_detection.ipynb    (Data Prep & ML Training Script)
  └── train_model.py              (Standalone Training script)
```

## Setup & Running

1. **Install Requirements:**
   ```bash
   pip install -r requirements.txt
   ```

2. **Generate the Machine Learning Model (.pkl file):**
   ```bash
   python train_model.py
   ```
   *This loads the datasets, tests the algorithms, extracts feature importance, and saves the highly accurate `model.pkl` to the root folder.*

3. **Start the Web Interface:**
   ```bash
   python app.py
   ```
   *Server will start optimally on `http://127.0.0.1:5000/`. You can navigate there to interact with the Glassmorphism UI.*

## Adding the Extension (Optional)
If you want to use the extension format:
1. Open Chrome/Edge and go to `chrome://extensions/`
2. Enable "Developer mode" on the top right
3. Click "Load unpacked"
4. Select the `/extension` directory in this folder structure.
5. While running `app.py`, click your new extension icon to scan websites automatically!

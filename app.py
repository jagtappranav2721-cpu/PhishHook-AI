from flask import Flask, request, jsonify, render_template
import pickle
import numpy as np
from feature_extraction import FeatureExtractor
import os

app = Flask(__name__)

# Load Model Configuration
model_path = os.path.join(os.path.dirname(__file__), 'model.pkl')
try:
    with open(model_path, 'rb') as file:
        model = pickle.load(file)
except FileNotFoundError:
    model = None
    print("Warning: model.pkl not found. Please run train_model.py or jupyter notebook first.")

@app.route('/')
def home():
    return render_template('index.html')

@app.route('/predict', methods=['POST'])
def predict():
    if not model:
        return jsonify({'error': 'Model not trained or model.pkl missing.'}), 500

    data = request.get_json()
    url = data.get('url')
    
    if not url:
        return jsonify({'error': 'URL is required'}), 400
        
    try:
        extractor = FeatureExtractor(url)
        features = extractor.generate_features()
        
        # Reshape for single prediction
        features_reshaped = np.array(features).reshape(1, -1)
        
        prediction = model.predict(features_reshaped)[0]
        
        # Determine confidence using predict_proba if available
        confidence = 0
        if hasattr(model, 'predict_proba'):
            probas = model.predict_proba(features_reshaped)[0]
            confidence = max(probas) * 100
        
        # Output result mapping (1: Legitimate, -1/0: Phishing depending on output)
        if prediction == 1:
            status = 'Legitimate Website ✅'
            is_phishing = False
        else:
            status = 'Phishing Website ⚠️'
            is_phishing = True
            
        return jsonify({
            'status': status,
            'is_phishing': is_phishing,
            'confidence': round(confidence, 2),
            'features': features # For analysis debugging in UI if wanted
        })

    except Exception as e:
        return jsonify({'error': str(e)}), 500

import os

if __name__ == "__main__":
    # Get port from environment variable, default to 5000
    port = int(os.environ.get("PORT", 5000))
    # Bind to 0.0.0.0 to make it accessible to Render
    app.run(host="0.0.0.0", port=port)

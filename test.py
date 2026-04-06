from feature_extraction import FeatureExtractor
import pickle
import numpy as np
import pprint

url = "http://login-update-account-verification-paypal.com"
extractor = FeatureExtractor(url)
features = extractor.generate_features()

with open('model.pkl', 'rb') as file:
    model = pickle.load(file)

features_reshaped = np.array(features).reshape(1, -1)
prediction = model.predict(features_reshaped)[0]

probas = model.predict_proba(features_reshaped)[0]

print("Extracted Features:")
pprint.pprint(features)
print(f"Prediction: {prediction}")
print(f"Probabilities: {probas}")

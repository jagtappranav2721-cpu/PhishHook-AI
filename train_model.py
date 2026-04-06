import pandas as pd
from scipy.io import arff
import matplotlib.pyplot as plt
from sklearn.model_selection import train_test_split
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
from xgboost import XGBClassifier
from sklearn.metrics import accuracy_score, r2_score, mean_squared_error
import numpy as np
import pickle

print("1. Data Loading and Conversion")
# Load ARFF format into pandas dataframe
data, meta = arff.loadarff('dataset/Training Dataset.arff')
df = pd.DataFrame(data)

# Convert byte strings to strings and then to integers where applicable
for col in df.columns:
    if df[col].dtype == object:
        df[col] = df[col].str.decode('utf-8').astype(int)

# Save to CSV
df.to_csv('dataset/phishing.csv', index=False)
print("Dataset converted and saved to dataset/phishing.csv")

print("2. Train-Test Split (80-20)")
# Define Features (X) and Target (y)
X = df.drop('Result', axis=1)
y = df['Result']

# Train-Test Split (80% training, 20% testing)
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

print("Training Set Shape:", X_train.shape)
print("Testing Set Shape:", X_test.shape)

print("3. Model Training & Evaluation")
# Because XGBoost requires labels to be 0 or 1, we will map y (-1, 1) -> (0, 1)
y_train_xgb = y_train.map({-1: 0, 1: 1})
y_test_xgb = y_test.map({-1: 0, 1: 1})

# Initialize Models
models = {
    "Logistic Regression": LogisticRegression(max_iter=1000),
    "Decision Tree": DecisionTreeClassifier(random_state=42),
    "Random Forest": RandomForestClassifier(n_estimators=100, random_state=42),
    "XGBoost": XGBClassifier(use_label_encoder=False, eval_metric='logloss', random_state=42)
}

results = {}

for name, model in models.items():
    print(f"Training {name}...")
    if name == "XGBoost":
        model.fit(X_train, y_train_xgb)
        y_pred = model.predict(X_test)
        # Map predictions back for R2/RMSE calculations
        y_pred_mapped = np.where(y_pred == 0, -1, 1)
        y_test_eval = y_test
        y_pred_eval = y_pred_mapped
        acc = accuracy_score(y_test_xgb, y_pred)
    else:
        model.fit(X_train, y_train)
        y_pred = model.predict(X_test)
        y_test_eval = y_test
        y_pred_eval = y_pred
        acc = accuracy_score(y_test, y_pred)
        
    r2 = r2_score(y_test_eval, y_pred_eval)
    rmse = np.sqrt(mean_squared_error(y_test_eval, y_pred_eval))
    
    results[name] = {"Accuracy": acc, "R2 Score": r2, "RMSE": rmse}
    print(f"{name} Results - Accuracy: {acc:.4f}, R2: {r2:.4f}, RMSE: {rmse:.4f}")

print("4. Select and Save the Best Model")
results_df = pd.DataFrame(results).T
best_model_name = results_df['Accuracy'].idxmax()
print(f"Best Model: {best_model_name}")

# Save the Random Forest model directly (highly reliable)
model_to_save = models['Random Forest']
with open('model.pkl', 'wb') as file:
    pickle.dump(model_to_save, file)
    
print("Model 'model.pkl' created successfully!")

importances = model_to_save.feature_importances_
indices = np.argsort(importances)[::-1][:15] # Top 15 features

plt.figure(figsize=(12, 6))
plt.title("Top 15 Feature Importances - Random Forest")
plt.bar(range(15), importances[indices], align="center")
plt.xticks(range(15), [X.columns[i] for i in indices], rotation=45, ha='right')
plt.tight_layout()
plt.savefig('static/feature_importance.png')
print("Feature importance graph saved to static/feature_importance.png")

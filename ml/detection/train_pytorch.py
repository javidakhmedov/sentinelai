import os
import glob
import joblib
import numpy as np
import pandas as pd
import torch
import torch.nn as nn
from torch.utils.data import TensorDataset, DataLoader
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.metrics import accuracy_score, f1_score, classification_report
import mlflow

device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
print(f"Istifade olunan cihaz: {device} ({torch.cuda.get_device_name(0) if torch.cuda.is_available() else 'CPU'})")

# 1. Data yukleme ve temizleme
print("1. CSV fayllari oxunur...")
csv_files = glob.glob("detection/data/**/*.csv", recursive=True)
df = pd.concat([pd.read_csv(f, low_memory=False).rename(columns=str.strip) for f in csv_files], ignore_index=True)

df.replace([np.inf, -np.inf], np.nan, inplace=True)
df.dropna(inplace=True)

y_raw = df["Label"].str.strip()
X = df.drop(columns=["Label"]).select_dtypes(include=[np.number])

# Neyron sebekeleri ucun datani standartlasdirmaq (Scaling) mutleqdir
scaler = StandardScaler()
X_scaled = scaler.fit_transform(X.values.astype(np.float32))

le = LabelEncoder()
y = le.fit_transform(y_raw)
num_classes = len(le.classes_)
input_dim = X_scaled.shape[1]

X_train, X_test, y_train, y_test = train_test_split(
    X_scaled, y, test_size=0.2, random_state=42, stratify=y
)

# DataLoader-ler (RTX 4060 ucun boyuk batch_size cox suretli isleyir)
train_ds = TensorDataset(torch.tensor(X_train), torch.tensor(y_train, dtype=torch.long))
test_ds = TensorDataset(torch.tensor(X_test), torch.tensor(y_test, dtype=torch.long))

train_loader = DataLoader(train_ds, batch_size=2048, shuffle=True)
test_loader = DataLoader(test_ds, batch_size=4096, shuffle=False)

# 2. Model Arxitekturasi (Deep MLP + BatchNorm + Dropout)
class AttackClassifierMLP(nn.Module):
    def __init__(self, in_features, num_classes):
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(in_features, 256),
            nn.BatchNorm1d(256),
            nn.ReLU(),
            nn.Dropout(0.3),
            nn.Linear(256, 128),
            nn.BatchNorm1d(128),
            nn.ReLU(),
            nn.Dropout(0.2),
            nn.Linear(128, 64),
            nn.ReLU(),
            nn.Linear(64, num_classes)
        )

    def forward(self, x):
        return self.net(x)

# 3. Zero-Day Anomaliya ucun Autoencoder Arxitekturasi
class TrafficAutoencoder(nn.Module):
    def __init__(self, in_features):
        super().__init__()
        self.encoder = nn.Sequential(
            nn.Linear(in_features, 48),
            nn.ReLU(),
            nn.Linear(48, 24),
            nn.ReLU(),
            nn.Linear(24, 12)
        )
        self.decoder = nn.Sequential(
            nn.Linear(12, 24),
            nn.ReLU(),
            nn.Linear(24, 48),
            nn.ReLU(),
            nn.Linear(48, in_features)
        )

    def forward(self, x):
        return self.decoder(self.encoder(x))

mlflow.set_experiment("SentinelAI_Detection_CICIDS2017")

# --- HISSƏ A: MLP Training ---
print("\n2. PyTorch MLP modeli RTX 4060-da train edilir...")
with mlflow.start_run(run_name="PyTorch_MLP_GPU"):
    mlp = AttackClassifierMLP(input_dim, num_classes).to(device)
    criterion = nn.CrossEntropyLoss()
    optimizer = torch.optim.AdamW(mlp.parameters(), lr=1e-3, weight_decay=1e-4)
    epochs = 10

    mlflow.log_params({"model": "MLP", "epochs": epochs, "batch_size": 2048, "lr": 1e-3})

    for epoch in range(epochs):
        mlp.train()
        total_loss = 0
        for bx, by in train_loader:
            bx, by = bx.to(device), by.to(device)
            optimizer.zero_grad()
            out = mlp(bx)
            loss = criterion(out, by)
            loss.backward()
            optimizer.step()
            total_loss += loss.item()
        print(f"   Epoch [{epoch+1}/{epochs}] - Loss: {total_loss/len(train_loader):.4f}")

    mlp.eval()
    all_preds = []
    with torch.no_grad():
        for bx, _ in test_loader:
            bx = bx.to(device)
            preds = mlp(bx).argmax(dim=1).cpu().numpy()
            all_preds.extend(preds)

    acc = accuracy_score(y_test, all_preds)
    f1_macro = f1_score(y_test, all_preds, average="macro")
    f1_weighted = f1_score(y_test, all_preds, average="weighted")

    mlflow.log_metric("accuracy", acc)
    mlflow.log_metric("f1_macro", f1_macro)
    mlflow.log_metric("f1_weighted", f1_weighted)

    os.makedirs("detection/models", exist_ok=True)
    torch.save(mlp.state_dict(), "detection/models/mlp_cicids.pt")
    joblib.dump(scaler, "detection/models/scaler.pkl")
    print(f"\nMLP Neticesi -> Accuracy: {acc:.4f} | F1 Weighted: {f1_weighted:.4f}")

# --- HISSƏ B: Autoencoder (Yalniz BENIGN trafikle) ---
print("\n3. Autoencoder (Zero-Day Anomaly Detector) train edilir...")
benign_idx = np.where(le.classes_ == "BENIGN")[0][0]
X_train_benign = X_train[y_train == benign_idx]

ae_loader = DataLoader(TensorDataset(torch.tensor(X_train_benign)), batch_size=2048, shuffle=True)
ae = TrafficAutoencoder(input_dim).to(device)
ae_criterion = nn.MSELoss()
ae_optimizer = torch.optim.Adam(ae.parameters(), lr=1e-3)

for epoch in range(8):
    ae.train()
    total_loss = 0
    for (bx,) in ae_loader:
        bx = bx.to(device)
        ae_optimizer.zero_grad()
        recon = ae(bx)
        loss = ae_criterion(recon, bx)
        loss.backward()
        ae_optimizer.step()
        total_loss += loss.item()
    print(f"   AE Epoch [{epoch+1}/8] - Reconstruction MSE: {total_loss/len(ae_loader):.5f}")

# Normal trafik ucun xeta heddini (Threshold - 95-ci persentil) teyin edirik
ae.eval()
with torch.no_grad():
    sample_benign = torch.tensor(X_train_benign[:50000]).to(device)
    recon_errors = torch.mean((ae(sample_benign) - sample_benign) ** 2, dim=1).cpu().numpy()
    threshold = float(np.percentile(recon_errors, 95))

torch.save({"state_dict": ae.state_dict(), "threshold": threshold, "input_dim": input_dim}, "detection/models/autoencoder.pt")
print(f"Autoencoder hazirdir! Anomaliya heddi (Threshold): {threshold:.5f}")

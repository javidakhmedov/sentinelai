import os
import glob
import pandas as pd
import numpy as np
import xgboost as xgb
import mlflow
import mlflow.xgboost
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from sklearn.metrics import classification_report, f1_score, accuracy_score

print("1. CSV fayllari oxunur...")
csv_files = glob.glob("detection/data/**/*.csv", recursive=True)
if not csv_files:
    raise FileNotFoundError("CSV fayllari tapilmadi! detection/data/ qovlugunu yoxla.")

df_list = []
for f in csv_files:
    print(f"   Yuklenir: {os.path.basename(f)}")
    temp = pd.read_csv(f, low_memory=False)
    temp.columns = temp.columns.str.strip()
    df_list.append(temp)

df = pd.concat(df_list, ignore_index=True)
print(f"Umumi setir sayi: {len(df):,} | Sutun sayi: {df.shape[1]}")

print("2. Data temizlenir (Infinity, NaN, dublikatlar)...")
df.replace([np.inf, -np.inf], np.nan, inplace=True)
df.dropna(inplace=True)

# Label sutununu ayiririq
label_col = "Label"
y_raw = df[label_col].str.strip()
X = df.drop(columns=[label_col])

# Yalniz reqemsal sutunlari saxlayiriq
X = X.select_dtypes(include=[np.number])

# Sinifleri kodlayiriq (BENIGN -> 0, DDoS, PortScan ve s. -> 1, 2, ...)
le = LabelEncoder()
y = le.fit_transform(y_raw)
num_classes = len(le.classes_)
print(f"Askarlanan sinifler ({num_classes} eded): {list(le.classes_)}")

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

print("3. RTX 4060 (CUDA) uzerinde XGBoost train baslayir...")
mlflow.set_experiment("SentinelAI_Detection_CICIDS2017")

with mlflow.start_run(run_name="XGBoost_GPU_Baseline"):
    params = {
        "tree_method": "hist",
        "device": "cuda",
        "objective": "multi:softprob",
        "num_class": num_classes,
        "max_depth": 8,
        "learning_rate": 0.1,
        "n_estimators": 200,
        "eval_metric": "mlogloss",
        "random_state": 42
    }
    mlflow.log_params(params)

    model = xgb.XGBClassifier(**params)
    model.fit(
        X_train, y_train,
        eval_set=[(X_test, y_test)],
        verbose=50
    )

    print("4. Test seti uzerinde qiymetlendirme...")
    y_pred = model.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    f1_macro = f1_score(y_test, y_pred, average="macro")
    f1_weighted = f1_score(y_test, y_pred, average="weighted")

    mlflow.log_metric("accuracy", acc)
    mlflow.log_metric("f1_macro", f1_macro)
    mlflow.log_metric("f1_weighted", f1_weighted)

    os.makedirs("detection/models", exist_ok=True)
    model.save_model("detection/models/xgb_cicids.json")
    np.save("detection/models/label_classes.npy", le.classes_)
    mlflow.log_artifact("detection/models/xgb_cicids.json")

    print("\n--- NETICELER ---")
    print(f"Accuracy    : {acc:.4f}")
    print(f"F1 (Macro)  : {f1_macro:.4f}")
    print(f"F1 (Weighted): {f1_weighted:.4f}\n")
    print(classification_report(y_test, y_pred, target_names=le.classes_, zero_division=0))

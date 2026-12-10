import json
import sys

import joblib
import matplotlib
import numpy as np
import pandas as pd
from sklearn.metrics import classification_report, confusion_matrix, precision_recall_fscore_support
from sklearn.model_selection import train_test_split
from xgboost import XGBClassifier

matplotlib.use("Agg")
import matplotlib.pyplot as plt

sys.stdout.reconfigure(encoding="utf-8")

print("Chargement des données...")
df = pd.read_csv("echantillon_ml.csv", low_memory=False)
df["y"] = (df["label"] == "Malicious").astype(int)

# --- 1. Features (les tiennes) ---
df["port_dest"] = df["id_resp_p"].fillna(0)
df["est_port_bas"] = (df["port_dest"] < 1024).astype(int)
duree = df["duration"].fillna(0).clip(lower=0.001)
# Si la durée est inconnue, on met 0 au lieu d'une valeur artificielle énorme
df["paquets_par_seconde"] = np.where(df["duration"].isna(), 0, df["orig_pkts"] / duree)
df["octets_par_seconde"] = np.where(df["duration"].isna(), 0, df["orig_bytes"].fillna(0) / duree)
df["ratio_octets"] = df["resp_bytes"].fillna(0) / (df["orig_bytes"].fillna(0) + 1)
for c in ["duration", "orig_bytes", "resp_bytes"]:
    df[c + "_manquant"] = df[c].isna().astype(int)

NUM = ["duration", "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts",
       "orig_ip_bytes", "resp_ip_bytes", "missed_bytes",
       "port_dest", "est_port_bas", "paquets_par_seconde", "octets_par_seconde",
       "ratio_octets", "duration_manquant", "orig_bytes_manquant", "resp_bytes_manquant"]
CAT = ["proto", "conn_state"]

# --- 2. Doublons supprimés AVANT toute séparation ---
avant = len(df)
df = df.drop_duplicates(subset=NUM + CAT + ["y", "scenario"]).reset_index(drop=True)
print(f"Doublons supprimés : {avant - len(df)} (reste {len(df)} lignes)")

X = pd.get_dummies(df[NUM + CAT].fillna(0), columns=CAT)
y = df["y"]


def nouveau_modele(y_train):
    # Un seul mécanisme pour le déséquilibre : le poids des classes (pas de SMOTE)
    return XGBClassifier(
        n_estimators=300, max_depth=6, learning_rate=0.1,
        subsample=0.8, colsample_bytree=0.8,
        scale_pos_weight=(y_train == 0).sum() / (y_train == 1).sum(),
        n_jobs=-1, random_state=42, eval_metric="logloss")


# --- 3. Évaluation 1 : séparation au hasard (cas facile) ---
X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)
pred_alea = nouveau_modele(y_tr).fit(X_tr, y_tr).predict(X_te)
print("\n=== Évaluation 1 : séparation au hasard (cas facile) ===")
print(classification_report(y_te, pred_alea, target_names=["Bénin", "Malveillant"], digits=3))
cm_alea = confusion_matrix(y_te, pred_alea)

# --- 4. Évaluation 2 : scénario jamais vu (cas réaliste) ---
print("=== Évaluation 2 : test sur un scénario jamais vu ===")
lignes, predictions = [], []
for sc in ["CTU-IoT-Malware-Capture-34-1", "CTU-IoT-Malware-Capture-48-1", "CTU-IoT-Malware-Capture-49-1"]:
    test = df["scenario"] == sc
    m = nouveau_modele(y[~test]).fit(X[~test], y[~test])
    proba = m.predict_proba(X[test])[:, 1]
    pred = (proba >= 0.5).astype(int)
    p, r, f, _ = precision_recall_fscore_support(y[test], pred, labels=[0, 1], zero_division=0)
    lignes.append({"scénario": sc.replace("CTU-IoT-Malware-Capture-", ""),
                   "bénins": int((y[test] == 0).sum()), "malveillants": int((y[test] == 1).sum()),
                   "bénin P": round(p[0], 3), "bénin R": round(r[0], 3), "bénin F1": round(f[0], 3),
                   "malv. P": round(p[1], 3), "malv. R": round(r[1], 3), "malv. F1": round(f[1], 3)})
    d = df.loc[test, ["label", "scenario", "proto", "conn_state", "duration", "orig_bytes", "resp_bytes"]].copy()
    d["proba_malveillant"] = proba
    predictions.append(d)
tableau = pd.DataFrame(lignes)
pd.set_option("display.width", 200)
print(tableau.to_string(index=False))
print("P = précision, R = rappel")

pred_df = pd.concat(predictions)
pred_df["prediction"] = np.where(pred_df["proba_malveillant"] >= 0.5, "Malveillant", "Bénin")
pred_df["correct"] = (pred_df["label"] == "Malicious") == (pred_df["proba_malveillant"] >= 0.5)
y_vrai = (pred_df["label"] == "Malicious").astype(int)
cm_sc = confusion_matrix(y_vrai, (pred_df["proba_malveillant"] >= 0.5).astype(int))

# --- 5. Fichiers pour le dashboard ---
fig, axes = plt.subplots(1, 2, figsize=(10, 4))
for ax, cm, titre in [(axes[0], cm_alea, "Séparation au hasard (facile)"),
                      (axes[1], cm_sc, "Scénarios jamais vus (réaliste)")]:
    ax.imshow(cm, cmap="Blues")
    for i in range(2):
        for j in range(2):
            ax.text(j, i, f"{cm[i, j]}", ha="center", va="center",
                    color="white" if cm[i, j] > cm.max() / 2 else "black")
    ax.set_xticks([0, 1]); ax.set_xticklabels(["Prédit bénin", "Prédit malv."])
    ax.set_yticks([0, 1]); ax.set_yticklabels(["Réel bénin", "Réel malv."])
    ax.set_title(titre)
plt.tight_layout()
plt.savefig("ml_v7_matrices_confusion.png", dpi=150)
plt.close()

final = nouveau_modele(y).fit(X, y)
pd.DataFrame({"feature": X.columns, "importance": final.feature_importances_}) \
    .sort_values("importance", ascending=False).to_csv("ml_v7_feature_importances.csv", index=False)

pred_df.sample(n=min(1000, len(pred_df)), random_state=42).to_csv("ml_v7_predictions.csv", index=False)
tableau.to_csv("ml_v7_scenarios_inconnus.csv", index=False)

rapport = classification_report(y_te, pred_alea, output_dict=True)
with open("ml_v7_resume.json", "w", encoding="utf-8") as f:
    json.dump({
        "aleatoire": {"accuracy": rapport["accuracy"], "f1_benin": rapport["0"]["f1-score"],
                      "f1_malveillant": rapport["1"]["f1-score"]},
        "scenarios_inconnus": tableau.to_dict(orient="records"),
    }, f, indent=4, ensure_ascii=False)

joblib.dump({"modele": final, "colonnes": list(X.columns)}, "modele_final_v7.joblib")
print("\nFichiers créés : ml_v7_matrices_confusion.png, ml_v7_feature_importances.csv,")
print("ml_v7_predictions.csv, ml_v7_scenarios_inconnus.csv, ml_v7_resume.json, modele_final_v7.joblib")
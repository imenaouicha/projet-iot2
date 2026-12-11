import json
from pathlib import Path

import pandas as pd
import streamlit as st
import matplotlib.image as mpimg

# --- Configuration de la page ---
st.set_page_config(
    page_title="IoT-23 Analytics",
    layout="wide",
    initial_sidebar_state="expanded"
)

# On cache le menu "Deploy" et le footer de Streamlit pour faire plus pro
hide_streamlit_style = """
            <style>
            #MainMenu {visibility: hidden;}
            footer {visibility: hidden;}
            header {visibility: hidden;}
            </style>
            """
st.markdown(hide_streamlit_style, unsafe_allow_html=True)

DATA = Path(__file__).parent

# --- Fonction de chargement ---
def charger_csv(nom):
    try:
        fichier = next(DATA.glob(f"{nom}*.csv"))
        df = pd.read_csv(fichier, encoding="utf-8-sig")
        return df.rename(columns={"_id": "valeur", "total": "nombre"})
    except StopIteration:
        return None

# --- Barre de navigation ---
st.sidebar.title("IoT-23 Analytics")
st.sidebar.markdown("Plateforme d'analyse de trafic réseau")
st.sidebar.markdown("---")

page = st.sidebar.radio(
    "Navigation",
    ["Vue d'ensemble", "Topologie du réseau", "Performances", "Détection d'intrusions", "Analyses détaillées"]
)

# --- PAGE 1 : Vue d'ensemble ---
if page == "Vue d'ensemble":
    st.title("Vue d'ensemble du Trafic")
    st.markdown("Analyse globale des communications réseau du dataset IoT-23.")
    
    labels = charger_csv("01_")
    protocoles = charger_csv("04_")

    if labels is not None:
        total = int(labels["nombre"].sum())
        benins = int(labels.loc[labels["valeur"] == "Benign", "nombre"].sum())
        malveillants = total - benins
        
        c1, c2, c3 = st.columns(3)
        c1.metric("Flux au total", f"{total:,}".replace(",", " "))
        c2.metric("Flux bénins", f"{benins:,}".replace(",", " "), f"{benins / total:.2%}")
        c3.metric("Flux malveillants", f"{malveillants:,}".replace(",", " "))

        st.markdown("---")
        col1, col2 = st.columns(2)
        with col1:
            st.subheader("Répartition des classes")
            st.bar_chart(labels.set_index("valeur")["nombre"])
        with col2:
            st.subheader("Répartition des protocoles")
            if protocoles is not None:
                st.bar_chart(protocoles.set_index("valeur")["nombre"])

# --- PAGE 2 : Topologie du réseau ---
elif page == "Topologie du réseau":
    st.title("Topologie du réseau")
    st.markdown("Analyse des communications entre les hôtes via les graphes Neo4j et le monitoring Redis.")
    
    neo4j_top_degree = charger_csv("neo4j_top_degree")
    redis_top_src = charger_csv("redis_top_src")

    st.subheader("Hôtes les plus connectés")
    if neo4j_top_degree is not None:
        st.dataframe(neo4j_top_degree.head(10), use_container_width=True)
    else:
        st.warning("Données Neo4j non disponibles.")

    st.subheader("Sources de trafic les plus actives")
    if redis_top_src is not None:
        st.dataframe(redis_top_src.head(10), use_container_width=True)
    else:
        st.warning("Données Redis non disponibles.")

# --- PAGE 3 : Performances ---
elif page == "Performances":
    st.title("Performances des Bases de Données")
    st.markdown("Comparaison des temps d'exécution des requêtes sur MongoDB, Neo4j et Redis.")
    
    benchmark = charger_csv("benchmark")
    if benchmark is not None:
        st.dataframe(benchmark, use_container_width=True)
    else:
        st.warning("Données de benchmark non disponibles.")

# --- PAGE 4 : Détection d'intrusions ---
elif page == "Détection d'intrusions":
    st.title("Détection d'intrusions (Machine Learning)")
    st.markdown("Modèle XGBoost pour la classification Bénin / Malveillant.")
    
    try:
        with open(DATA / "ml_v7_resume.json", "r") as f:
            ml_resume = json.load(f)
        alea = ml_resume.get("aleatoire", {})
        
        m1, m2, m3 = st.columns(3)
        m1.metric("Accuracy", f"{alea.get('accuracy', 0):.4f}")
        m2.metric("F1-score (Bénin)", f"{alea.get('f1_benin', 0):.4f}")
        m3.metric("F1-score (Malveillant)", f"{alea.get('f1_malveillant', 0):.4f}")

        st.markdown("---")
        st.subheader("Matrices de Confusion")
        st.markdown("Évaluation sur données connues vs scénarios inconnus.")
        try:
            image = mpimg.imread(DATA / "ml_v7_matrices_confusion.png")
            st.image(image, use_container_width=True)
        except FileNotFoundError:
            st.warning("Image des matrices non trouvée.")
    except FileNotFoundError:
        st.warning("Résumé ML non trouvé.")

# --- PAGE 5 : Analyses détaillées ---
elif page == "Analyses détaillées":
    st.title("Analyses détaillées du modèle")
    st.markdown("Interprétabilité et évaluation par scénario.")
    
    col_ml1, col_ml2 = st.columns(2)
    with col_ml1:
        st.subheader("Importance des Features")
        try:
            features = pd.read_csv(DATA / "ml_v7_feature_importances.csv").head(10)
            st.dataframe(features, hide_index=True, use_container_width=True)
        except FileNotFoundError:
            st.warning("Données non trouvées.")

    with col_ml2:
        st.subheader("Évaluation par Scénario Inconnu")
        try:
            scen = pd.read_csv(DATA / "ml_v7_scenarios_inconnus.csv")
            st.dataframe(scen, hide_index=True, use_container_width=True)
        except FileNotFoundError:
            st.warning("Données non trouvées.")
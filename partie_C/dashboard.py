
from pathlib import Path
import json
import pandas as pd
import streamlit as st


# ============================================================
# CONFIGURATION
# ============================================================

st.set_page_config(
    page_title="IoT-23 | Analytics",
    page_icon="I",
    layout="wide",
    initial_sidebar_state="expanded"
)

DATA = Path(__file__).resolve().parent
ROOT = DATA.parent

# Palette sobre
NAVY = "#183653"
BLUE = "#315B7D"
STEEL = "#71869A"
GREEN = "#527C68"
RED = "#B65D5D"
GREY = "#64748B"


# ============================================================
# IDENTITE VISUELLE
# ============================================================

st.markdown("""
<style>
    @import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&family=Manrope:wght@400;500;600;700;800&display=swap');

    html, body, [class*="css"] {
        font-family: 'DM Sans', sans-serif;
        color: #263746;
    }

    .stApp {
        background: #FFFFFF;
    }

    [data-testid="stHeader"] {
        background: #FFFFFF;
        border-bottom: 1px solid #E8EDF1;
    }

    [data-testid="stSidebar"] {
        background: #183653;
        border-right: none;
    }

    [data-testid="stSidebar"] * {
        color: #FFFFFF !important;
    }

    [data-testid="stSidebar"] [data-testid="stRadio"] label {
        padding: 9px 12px;
        border-radius: 4px;
        font-size: 14px;
    }

    [data-testid="stSidebar"] [data-testid="stRadio"] label:hover {
        background: rgba(255,255,255,0.10);
    }

    [data-testid="stSidebar"] hr {
        border-color: rgba(255,255,255,0.18);
    }

    .brand {
        font-family: 'Manrope', sans-serif;
        font-size: 21px;
        font-weight: 800;
        letter-spacing: -0.7px;
        color: #FFFFFF;
        margin-top: 10px;
    }

    .brand-subtitle {
        color: #C4D1DC;
        font-size: 11px;
        letter-spacing: 1.5px;
        text-transform: uppercase;
        margin-top: 4px;
    }

    .page-eyebrow {
        color: #71869A;
        font-size: 11px;
        font-weight: 700;
        letter-spacing: 1.7px;
        text-transform: uppercase;
        margin-bottom: 8px;
    }

    .page-title {
        font-family: 'Manrope', sans-serif;
        color: #183653;
        font-size: 31px;
        font-weight: 800;
        letter-spacing: -1px;
        line-height: 1.2;
        margin-bottom: 8px;
    }

    .page-description {
        color: #64748B;
        font-size: 14px;
        margin-bottom: 26px;
        line-height: 1.6;
    }

    .section-title {
        font-family: 'Manrope', sans-serif;
        font-size: 17px;
        font-weight: 700;
        color: #183653;
        margin-top: 14px;
        margin-bottom: 5px;
    }

    .section-description {
        color: #7A8997;
        font-size: 12px;
        margin-bottom: 15px;
    }

    .number-label {
        color: #718096;
        font-size: 11px;
        text-transform: uppercase;
        letter-spacing: 1px;
        font-weight: 700;
        margin-bottom: 7px;
    }

    .number-value {
        color: #183653;
        font-family: 'Manrope', sans-serif;
        font-size: 27px;
        font-weight: 800;
        letter-spacing: -0.8px;
        line-height: 1.25;
    }

    .number-note {
        color: #8492A0;
        font-size: 11px;
        margin-top: 5px;
    }

    .stat-block {
        padding: 13px 15px;
        border-left: 2px solid #D8E1E8;
        min-height: 76px;
    }

    .stat-block.green {
        border-left-color: #527C68;
    }

    .stat-block.red {
        border-left-color: #B65D5D;
    }

    .stat-block.blue {
        border-left-color: #315B7D;
    }

    .stat-block.green .number-value {
        color: #527C68;
    }

    .stat-block.red .number-value {
        color: #B65D5D;
    }

    .stButton button {
        border-radius: 4px;
        border: 1px solid #D9E1E8;
    }

    [data-testid="stDataFrame"] {
        border: 1px solid #E8EDF1;
        border-radius: 4px;
    }

    hr {
        border-color: #E8EDF1;
    }

    h1, h2, h3 {
        font-family: 'Manrope', sans-serif !important;
        color: #183653 !important;
    }

    [data-testid="stCaptionContainer"] {
        color: #7A8997;
    }

    footer {
        visibility: hidden;
    }
</style>
""", unsafe_allow_html=True)


# ============================================================
# CHARGEMENT DES FICHIERS
# ============================================================

def trouver_fichier(nom):
    """Cherche d'abord dans partie_C, puis dans la racine du projet."""
    candidats = [
        DATA / nom,
        ROOT / nom
    ]

    for chemin in candidats:
        if chemin.exists():
            return chemin

    return None



@st.cache_data
def charger_csv(nom):
    chemin = trouver_fichier(nom)

    if chemin is None:
        return pd.DataFrame()

    try:
        if chemin.stat().st_size == 0:
            return pd.DataFrame()

        df = pd.read_csv(chemin)

        # Nettoyage des noms de colonnes
        df.columns = [str(c).strip() for c in df.columns]

        # Supprimer uniquement les lignes entièrement vides
        df = df.replace(r"^\s*$", pd.NA, regex=True)
        df = df.dropna(axis=0, how="all")

        # Supprimer les colonnes entièrement vides
        df = df.dropna(axis=1, how="all")

        if "_id" in df.columns:
            df = df.rename(columns={"_id": "valeur"})

        if "total" in df.columns:
            df = df.rename(columns={"total": "nombre"})

        return df.reset_index(drop=True)

    except (pd.errors.EmptyDataError, pd.errors.ParserError):
        return pd.DataFrame()

    except Exception as e:
        st.warning(f"Impossible de lire {nom} : {e}")
        return pd.DataFrame()


@st.cache_data
def charger_json(nom):
    chemin = trouver_fichier(nom)

    if chemin is None:
        return {}

    try:
        with open(chemin, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def nombre(df, colonne):
    if df.empty or colonne not in df.columns:
        return 0

    return pd.to_numeric(df[colonne], errors="coerce").fillna(0).sum()


def formater_nombre(valeur):
    try:
        return f"{int(valeur):,}".replace(",", " ")
    except (ValueError, TypeError):
        return "—"


def afficher_indicateur(titre, valeur, note="", couleur="blue"):
    st.markdown(
        f"""
        <div class="stat-block {couleur}">
            <div class="number-label">{titre}</div>
            <div class="number-value">{valeur}</div>
            <div class="number-note">{note}</div>
        </div>
        """,
        unsafe_allow_html=True
    )


def titre_page(section, titre, description):
    st.markdown(
        f"""
        <div class="page-eyebrow">{section}</div>
        <div class="page-title">{titre}</div>
        <div class="page-description">{description}</div>
        """,
        unsafe_allow_html=True
    )


def titre_section(titre, description=None):
    st.markdown(
        f'<div class="section-title">{titre}</div>',
        unsafe_allow_html=True
    )

    if description:
        st.markdown(
            f'<div class="section-description">{description}</div>',
            unsafe_allow_html=True
        )


def afficher_table(df, hauteur=500):
    if df is None or df.empty:
        st.info("Aucune donnée disponible dans ce fichier.")
        return

    df = df.copy()
    df = df.replace(r"^\s*$", pd.NA, regex=True)
    df = df.dropna(axis=0, how="all")
    df = df.dropna(axis=1, how="all")

    if df.empty or len(df.columns) == 0:
        st.info("Aucune donnée disponible dans ce fichier.")
        return

    hauteur_reelle = min(
        500,
        max(90, 38 + len(df) * 35),
        hauteur
    )

    st.dataframe(
        df,
        use_container_width=True,
        hide_index=True,
        height=hauteur_reelle
    )


def graphique_barres(df, categorie, valeur, horizontal=False):
    if df.empty or categorie not in df.columns or valeur not in df.columns:
        st.info("Données insuffisantes pour afficher ce graphique.")
        return

    donnees = df[[categorie, valeur]].copy()
    donnees[valeur] = pd.to_numeric(
        donnees[valeur], errors="coerce"
    )
    donnees = donnees.dropna()

    if donnees.empty:
        st.info("Aucune valeur numérique exploitable.")
        return

    donnees = donnees.set_index(categorie)

    if horizontal:
        donnees = donnees.sort_values(valeur, ascending=True)

    st.bar_chart(
        donnees,
        color=BLUE,
        horizontal=horizontal
    )


def afficher_fichier_absent(nom):
    st.caption(f"Fichier non disponible : {nom}")


# ============================================================
# DONNEES DU PROJET
# ============================================================

labels = charger_csv("01_repartition_labels.csv")
scenarios = charger_csv("02_connexions_scenarios.csv")
labels_scenario = charger_csv("03_labels_par_scenario.csv")
protocoles = charger_csv("04_protocoles.csv")
top_sources = charger_csv("05_top_ip_sources.csv")
top_destinations = charger_csv("06_top_ip_destinations.csv")
etats = charger_csv("07_etats_connexion.csv")

neo_degree = charger_csv("neo4j_top_degree.csv")
neo_in = charger_csv("neo4j_fan_in.csv")
neo_out = charger_csv("neo4j_fan_out.csv")
neo_ports = charger_csv("neo4j_malicious_ports.csv")
neo_paths = charger_csv("neo4j_shortest_path.csv")
neo_edges = charger_csv("neo4j_top_edges.csv")

redis_sources = charger_csv("redis_top_src.csv")
redis_protocoles = charger_csv("redis_proto_per_window.csv")
redis_temps = charger_csv("redis_traffic_timeseries.csv")

benchmark = charger_csv("benchmark.csv")

features = charger_csv("ml_v7_feature_importances.csv")
predictions = charger_csv("ml_v7_predictions.csv")
scenarios_inconnus = charger_csv("ml_v7_scenarios_inconnus.csv")
ml_resume = charger_json("ml_v7_resume.json")


# ============================================================
# PREPARATION DES INDICATEURS REELS
# ============================================================

total_flux = 0
total_benign = 0
total_malicious = 0

if not labels.empty and "valeur" in labels.columns and "nombre" in labels.columns:
    labels["nombre"] = pd.to_numeric(
        labels["nombre"], errors="coerce"
    ).fillna(0)

    total_flux = int(labels["nombre"].sum())

    for _, ligne in labels.iterrows():
        libelle = str(ligne["valeur"]).strip().lower()

        if libelle == "benign":
            total_benign = int(ligne["nombre"])

        elif libelle == "malicious":
            total_malicious = int(ligne["nombre"])

    if total_malicious == 0:
        total_malicious = total_flux - total_benign


# ============================================================
# NAVIGATION
# ============================================================

with st.sidebar:
    st.markdown(
        """
        <div class="brand">IoT-23 Analytics</div>
        <div class="brand-subtitle">Big Data · Network Security</div>
        """,
        unsafe_allow_html=True
    )

    st.markdown("---")

    page = st.radio(
        "NAVIGATION",
        [
            "Vue d'ensemble",
            "Données et stockage",
            "Analyse réseau",
            "Détection des intrusions",
            "Exploration détaillée"
        ],
        label_visibility="visible"
    )

    st.markdown("---")

    st.markdown(
        """
        
        """,
        unsafe_allow_html=True
    )


# ============================================================
# PAGE 1 — VUE D'ENSEMBLE
# ============================================================

if page == "Vue d'ensemble":

    titre_page(
        "PLATEFORME D'ANALYSE · IOT-23",
        "Vue d'ensemble",
        "Synthèse du traitement des flux réseau, de leur analyse et de la détection des activités malveillantes."
    )

    # Valeurs directement issues du fichier de répartition des labels
    c1, c2, c3, c4 = st.columns(4)

    with c1:
        afficher_indicateur(
            "Flux analysés",
            formater_nombre(total_flux),
            "Ensemble du jeu de données",
            "blue"
        )

    with c2:
        afficher_indicateur(
            "Flux bénins",
            formater_nombre(total_benign),
            "Label Benign",
            "green"
        )

    with c3:
        afficher_indicateur(
            "Flux malveillants",
            formater_nombre(total_malicious),
            "Label Malicious",
            "red"
        )

    with c4:
        nb_scenarios = len(scenarios) if not scenarios.empty else 0

        afficher_indicateur(
            "Scénarios",
            formater_nombre(nb_scenarios),
            "Scénarios présents dans l'export",
            "blue"
        )

    st.markdown("---")

    gauche, droite = st.columns([1.15, 1])

    with gauche:
        titre_section(
            "Répartition des classes",
            "Distribution des flux selon leur étiquette."
        )

        graphique_barres(labels, "valeur", "nombre")

    with droite:
        titre_section(
            "Répartition par protocole",
            "Volumes observés pour chaque protocole réseau."
        )

        graphique_barres(protocoles, "valeur", "nombre")

    st.markdown("---")

    gauche, droite = st.columns(2)

    with gauche:
        titre_section(
            "Volume par scénario",
            "Répartition des connexions dans les scénarios IoT-23."
        )

        graphique_barres(scenarios, "valeur", "nombre", horizontal=True)

    with droite:
        titre_section(
            "Principales adresses IP sources",
            "Adresses les plus représentées dans les flux."
        )

        if not top_sources.empty:
            col_ip = "valeur" if "valeur" in top_sources.columns else "ip"
            col_nb = "nombre" if "nombre" in top_sources.columns else (
                "total" if "total" in top_sources.columns else None
            )

            if col_nb:
                graphique_barres(
                    top_sources.head(10),
                    col_ip,
                    col_nb,
                    horizontal=True
                )
            else:
                afficher_table(top_sources.head(10))
        else:
            afficher_fichier_absent("05_top_ip_sources.csv")

    st.markdown("---")

    titre_section("Architecture du projet")

    architecture = pd.DataFrame({
        "Composant": [
            "MongoDB",
            "Neo4j",
            "Redis",
            "Machine Learning"
        ],
        "Rôle dans le projet": [
            "Stockage des flux réseau et agrégations",
            "Représentation des relations entre les hôtes",
            "Analyse des flux et des séries temporelles",
            "Classification des activités bénignes et malveillantes"
        ]
    })

    afficher_table(architecture, 190)


# ============================================================
# PAGE 2 — DONNEES ET STOCKAG
# ============================================================

elif page == "Données et stockage":

    titre_page(
        "STOCKAGE ET GESTION DES DONNÉES",
        "Données et stockage",
        "Qualité, structure et distribution des données IoT-23 après préparation et chargement."
    )

    c1, c2, c3 = st.columns(3)

    with c1:
        afficher_indicateur(
            "Documents",
            formater_nombre(total_flux),
            "Collection conn_flows_partie_a",
            "blue"
        )

    with c2:
        afficher_indicateur(
            "Bénins",
            formater_nombre(total_benign),
            "Documents étiquetés Benign",
            "green"
        )

    with c3:
        afficher_indicateur(
            "Malveillants",
            formater_nombre(total_malicious),
            "Documents étiquetés Malicious",
            "red"
        )

    st.markdown("---")

    gauche, droite = st.columns(2)

    with gauche:
        titre_section("Distribution des labels")
        graphique_barres(labels, "valeur", "nombre")

    with droite:
        titre_section("Distribution des protocoles")
        graphique_barres(protocoles, "valeur", "nombre")

    st.markdown("---")

    titre_section(
        "Connexions par scénario",
        "Nombre de flux enregistrés pour chaque scénario."
    )

    graphique_barres(scenarios, "valeur", "nombre", horizontal=True)

    st.markdown("---")

    titre_section(
        "Labels par scénario",
        "Répartition des classes selon les scénarios."
    )

    afficher_table(labels_scenario, 300)

    st.markdown("---")

    gauche, droite = st.columns(2)

    with gauche:
        titre_section("Principales IP sources")
        afficher_table(top_sources.head(10), 300)

    with droite:
        titre_section("Principales IP destinations")
        afficher_table(top_destinations.head(10), 300)

    st.markdown("---")

    titre_section("États des connexions")
    graphique_barres(etats, "valeur", "nombre", horizontal=True)
    afficher_table(etats, 260)


# ============================================================
# PAGE 3 — ANALYSE RESEAU
# ============================================================

elif page == "Analyse réseau":

    titre_page(
        "ANALYSE DES COMMUNICATIONS RÉSEAU",
        "Analyse réseau",
        "Exploration des communications entre hôtes, des relations réseau et de l'évolution du trafic."
    )

    st.markdown("### Topologie et relations réseau")

    gauche, droite = st.columns(2)

    with gauche:
        titre_section(
            "Hôtes les plus connectés",
            "Degrés entrants, sortants et degré total."
        )

        if not neo_degree.empty:
            afficher_table(neo_degree.head(15), 350)
        else:
            afficher_fichier_absent("neo4j_top_degree.csv")

    with droite:
        titre_section(
            "Principales sources Redis",
            "Adresses sources les plus actives."
        )

        if not redis_sources.empty:
            afficher_table(redis_sources.head(15), 350)
        else:
            afficher_fichier_absent("redis_top_src.csv")

    st.markdown("---")

    gauche, droite = st.columns(2)

    with gauche:
        titre_section(
            "Relations sortantes",
            "Hôtes présentant plusieurs destinations."
        )

        afficher_table(neo_out, 300)

    with droite:
        titre_section(
            "Relations entrantes",
            "Hôtes recevant des connexions depuis plusieurs sources."
        )

        afficher_table(neo_in, 300)

    st.markdown("---")

    titre_section(
        "Évolution temporelle du trafic",
        "Volumes observés par fenêtre temporelle dans Redis."
    )

    if not redis_temps.empty:
        df_temps = redis_temps.copy()

        if "window_start" in df_temps.columns:
            df_temps["window_start"] = pd.to_datetime(
                df_temps["window_start"], errors="coerce"
            )
            df_temps = df_temps.dropna(subset=["window_start"])
            df_temps = df_temps.sort_values("window_start")

        colonnes_trafic = [
            c for c in ["flows", "malicious", "benign"]
            if c in df_temps.columns
        ]

        if "window_start" in df_temps.columns and colonnes_trafic:
            graphique = df_temps.set_index("window_start")[colonnes_trafic]
            st.line_chart(graphique, color=[BLUE, RED, GREEN])
        else:
            afficher_table(df_temps.head(100))
    else:
        afficher_fichier_absent("redis_traffic_timeseries.csv")

    st.markdown("---")

    titre_section(
        "Répartition des protocoles par fenêtre",
        "Activité des protocoles dans les fenêtres temporelles Redis."
    )

    if not redis_protocoles.empty:
        afficher_table(redis_protocoles.head(100), 350)
    else:
        afficher_fichier_absent("redis_proto_per_window.csv")

    st.markdown("---")

    titre_section("Relations réseau principales")
    afficher_table(neo_edges.head(30), 350)

    st.markdown("---")

    gauche, droite = st.columns(2)

    with gauche:
        titre_section("Ports malveillants")
        afficher_table(neo_ports, 250)

    with droite:
        titre_section("Plus courts chemins")
        afficher_table(neo_paths, 250)


# ============================================================
# PAGE 4 — DETECTION DES INTRUSIONS
# ============================================================

elif page == "Détection des intrusions":

    titre_page(
        "CLASSIFICATION ET DÉTECTION DES INTRUSIONS",
        "Détection des intrusions",
        "Évaluation du modèle de classification et analyse des caractéristiques associées aux activités malveillantes."
    )

    # Calcul de la précision à partir des prédictions réelles
    accuracy = None

    if not predictions.empty:
        if "correct" in predictions.columns:
            correct = predictions["correct"].astype(str).str.lower().isin(
                ["true", "1", "yes"]
            )
            if len(correct) > 0:
                accuracy = correct.mean()

        elif {"label", "prediction"}.issubset(predictions.columns):
            accuracy = (
                predictions["label"].astype(str).str.lower()
                == predictions["prediction"].astype(str).str.lower()
            ).mean()

    if accuracy is None:
        for cle in ["accuracy", "accuracy_score", "test_accuracy"]:
            if cle in ml_resume:
                try:
                    accuracy = float(ml_resume[cle])
                    break
                except (ValueError, TypeError):
                    pass

    c1, c2, c3 = st.columns(3)

    with c1:
        valeur_accuracy = (
            f"{accuracy * 100:.2f} %" if accuracy is not None else "Non disponible"
        )
        afficher_indicateur(
            "Accuracy",
            valeur_accuracy,
            "Calculée à partir des prédictions",
            "blue"
        )

    with c2:
        afficher_indicateur(
            "Prédictions",
            formater_nombre(len(predictions)),
            "Lignes du fichier de prédictions",
            "blue"
        )

    with c3:
        nb_features = len(features) if not features.empty else 0
        afficher_indicateur(
            "Caractéristiques",
            formater_nombre(nb_features),
            "Variables d'importance disponibles",
            "blue"
        )

    st.markdown("---")

    titre_section(
        "Importance des caractéristiques",
        "Contribution relative des variables utilisées par le modèle."
    )

    if not features.empty and {"feature", "importance"}.issubset(features.columns):
        graphique_barres(
            features.sort_values("importance", ascending=True),
            "feature",
            "importance",
            horizontal=True
        )
    else:
        afficher_fichier_absent("ml_v7_feature_importances.csv")

    st.markdown("---")

    titre_section(
        "Matrice de confusion",
        "Évaluation des prédictions sur les classes étudiées."
    )

    matrice = trouver_fichier("ml_v7_matrices_confusion.png")

    if matrice:
        st.image(str(matrice), use_container_width=True)
    else:
        st.caption("Image de matrice de confusion non disponible.")

    st.markdown("---")

    titre_section(
        "Résultats par scénario inconnu",
        "Évaluation de la capacité de généralisation sur les scénarios non vus."
    )

    if not scenarios_inconnus.empty:
        afficher_table(scenarios_inconnus, 350)
    else:
        afficher_fichier_absent("ml_v7_scenarios_inconnus.csv")

    st.markdown("---")

    titre_section(
        "Exemples de prédictions",
        "Résultats enregistrés dans le fichier de prédictions du modèle."
    )

    if not predictions.empty:
        afficher_table(predictions.head(100), 400)
    else:
        afficher_fichier_absent("ml_v7_predictions.csv")


# ============================================================
# PAGE 5 — EXPLORATION DETAILLEE
# ============================================================

elif page == "Exploration détaillée":

    titre_page(
        "CONSULTATION DES RESULTATS",
        "Exploration détaillée",
        "Accès aux exports, aux résultats des analyses et aux données produites par les différentes parties du projet."
    )

    fichiers = {
        "Répartition des labels": labels,
        "Connexions par scénario": scenarios,
        "Labels par scénario": labels_scenario,
        "Protocoles": protocoles,
        "Top IP sources": top_sources,
        "Top IP destinations": top_destinations,
        "États des connexions": etats,
        "Neo4j — Degré des hôtes": neo_degree,
        "Neo4j — Relations entrantes": neo_in,
        "Neo4j — Relations sortantes": neo_out,
        "Neo4j — Relations principales": neo_edges,
        "Neo4j — Ports malveillants": neo_ports,
        "Neo4j — Plus courts chemins": neo_paths,
        "Redis — Top sources": redis_sources,
        "Redis — Protocoles par fenêtre": redis_protocoles,
        "Redis — Séries temporelles": redis_temps,
        "Benchmark": benchmark,
        "ML — Importance des variables": features,
        "ML — Scénarios inconnus": scenarios_inconnus,
        "ML — Prédictions": predictions
    }

    choix = st.selectbox(
        "Sélectionner un jeu de résultats",
        list(fichiers.keys())
    )

    resultat = fichiers[choix]

    titre_section(choix)

    if resultat.empty:
        st.info("Aucune donnée disponible pour cette sélection.")
    else:
        st.caption(
            f"{formater_nombre(len(resultat))} lignes · "
            f"{formater_nombre(len(resultat.columns))} colonnes"
        )

        afficher_table(resultat, 520)

        csv = resultat.to_csv(index=False).encode("utf-8-sig")

        nom_export = (
            choix.lower()
            .replace(" ", "_")
            .replace("—", "")
            .replace("é", "e")
            .replace("è", "e")
        )

        st.download_button(
            label="Exporter les données CSV",
            data=csv,
            file_name=f"iot23_{nom_export}.csv",
            mime="text/csv"
        )

    st.markdown("---")

    titre_section(
        "Comparaison des performances",
        "Résultats des opérations de benchmark enregistrées."
    )

    if not benchmark.empty:
        afficher_table(benchmark, 350)

        if {"Base", "Operation", "Median_s"}.issubset(benchmark.columns):
            donnees_benchmark = benchmark.copy()
            donnees_benchmark["Median_s"] = pd.to_numeric(
                donnees_benchmark["Median_s"], errors="coerce"
            )

            operation = st.selectbox(
                "Opération à comparer",
                sorted(donnees_benchmark["Operation"].dropna().unique()),
                key="benchmark_operation"
            )

            selection = donnees_benchmark[
                donnees_benchmark["Operation"] == operation
            ]

            if not selection.empty:
                graphique_barres(
                    selection,
                    "Base",
                    "Median_s",
                    horizontal=True
                )
    else:
        afficher_fichier_absent("benchmark.csv")


# ============================================================
# PIED DE PAGE
# ============================================================

st.markdown("---")

st.markdown(
    """
    <div style="
        text-align:center;
        color:#8794A0;
        font-size:11px;
        padding:8px 0 18px 0;
    ">
        IoT-23 Analytics · Big Data & Network Security
    </div>
    """,
    unsafe_allow_html=True
)

import numpy as np
import pandas as pd
import os
import pickle
import umap
from sklearn.cluster import DBSCAN
from sklearn.preprocessing import StandardScaler
import plotly.express as px


def reduire_dimensions(embeddings, n_neighbors=15, min_dist=0.1):
    """Réduit les embeddings 64D → 2D avec UMAP"""
    print("Réduction UMAP en cours (peut prendre 1-2 min)...")
    reducer = umap.UMAP(
        n_components=2,
        n_neighbors=n_neighbors,
        min_dist=min_dist,
        random_state=42,
        verbose=False
    )
    embeddings_2d = reducer.fit_transform(embeddings)
    print(f"UMAP terminé : {embeddings_2d.shape}")
    return embeddings_2d


def clusteriser(embeddings_2d, eps=0.5, min_samples=10):
    """Regroupe les points avec DBSCAN"""
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(embeddings_2d)

    dbscan = DBSCAN(eps=eps, min_samples=min_samples)
    labels = dbscan.fit_predict(X_scaled)

    n_clusters = len(set(labels)) - (1 if -1 in labels else 0)
    n_bruit    = int(np.sum(labels == -1))
    print(f"Clusters détectés : {n_clusters} | Points bruit : {n_bruit}")
    return labels


def visualiser_clusters(embeddings_2d, labels_reels, titre='Carte comportementale'):
    """
    Crée la visualisation interactive.
    labels_reels : liste de strings (ex: ['NORMAL', 'DoS', 'Probe', ...])
    """
    COULEURS = {
        'NORMAL':  '#00ff9d',
        'DoS':     '#ff3b5c',
        'Probe':   '#ffaa00',
        'R2L':     '#a855f7',
        'U2R':     '#00d4ff',
        'Autre':   '#888888',
    }

    df = pd.DataFrame({
        'x':      embeddings_2d[:, 0],
        'y':      embeddings_2d[:, 1],
        'famille': labels_reels
    })

    fig = px.scatter(
        df, x='x', y='y',
        color='famille',
        color_discrete_map=COULEURS,
        title=titre,
        template='plotly_dark',
        opacity=0.7
    )
    fig.update_traces(marker=dict(size=4))
    fig.update_layout(
        paper_bgcolor='#020810',
        plot_bgcolor='#071525',
        font_color='#c8e8f8',
        height=450
    )
    return fig


def simuler_clusters_demo(groupe_actif='Script Kiddies'):
    """
    Version démo avec données simulées pour l'interface Streamlit
    quand le vrai modèle n'est pas encore entraîné.
    """
    np.random.seed(42)
    familles = ['Légitimes', 'Script Kiddies', 'Groupes APT', 'Ransomware']
    centres  = {'Légitimes': (3, 3), 'Script Kiddies': (-2, 1),
                'Groupes APT': (1, -3), 'Ransomware': (-3, -2)}
    comptes  = {'Légitimes': 30, 'Script Kiddies': 20,
                'Groupes APT': 20, 'Ransomware': 15}

    rows = []
    for f in familles:
        cx, cy = centres[f]
        n = comptes[f]
        rows.extend([{'x': cx + np.random.randn()*0.8,
                      'y': cy + np.random.randn()*0.8,
                      'famille': f} for _ in range(n)])

    df = pd.DataFrame(rows)

    # Point actif
    cx, cy = centres.get(groupe_actif, (0, 0))
    point  = pd.DataFrame([{'x': cx, 'y': cy, 'famille': f'▶ {groupe_actif}'}])
    df     = pd.concat([df, point], ignore_index=True)

    COULEURS = {
        'Légitimes':          '#00ff9d',
        'Script Kiddies':     '#ffaa00',
        'Groupes APT':        '#a855f7',
        'Ransomware':         '#ff3b5c',
        f'▶ {groupe_actif}':  '#ffffff',
    }

    fig = px.scatter(
        df, x='x', y='y', color='famille',
        color_discrete_map=COULEURS,
        title='Clustering UMAP — Espace comportemental 2D (démo)',
        template='plotly_dark'
    )
    fig.update_layout(
        paper_bgcolor='#020810',
        plot_bgcolor='#071525',
        font_color='#c8e8f8',
        height=350
    )
    return fig


def sauvegarder_embeddings(embeddings_2d, labels):
    """Sauvegarde les embeddings pour les charger dans le dashboard"""
    import numpy as np
    np.save('models/embeddings_2d.npy', embeddings_2d)
    np.save('models/labels.npy', np.array(labels))
    print("✓ Embeddings sauvegardés")


def charger_et_afficher_vrais_clusters():
    """
    Charge les vrais embeddings calculés par train.py
    et retourne la figure Plotly avec les vrais clusters
    """
    import numpy as np
    import pickle
    import os

    chemin_emb = 'models/embeddings_2d.npy'
    chemin_lab = 'models/labels.npy'

    if not os.path.exists(chemin_emb):
        # Pas encore entraîné → version démo
        return simuler_clusters_demo()

    embeddings_2d = np.load(chemin_emb)
    labels_raw    = np.load(chemin_lab)
    le_label      = pickle.load(open('models/label_encoder.pkl', 'rb'))
    labels_texte  = le_label.inverse_transform(labels_raw)

    return visualiser_clusters(embeddings_2d, labels_texte,
                               titre='Vrais clusters — NSL-KDD')
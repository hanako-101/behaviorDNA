"""
train.py — Pipeline d'entraînement complet BehaviorDNA
Lancer avec : python train.py

Nécessite : data/KDDTrain+.txt (NSL-KDD dataset)
Téléchargement : https://www.unb.ca/csd/security/nsl.html
"""

from modules.feature_extraction import charger_dataset, extraire_features
from modules.autoencoder import entrainer_autoencoder, obtenir_embeddings
from modules.clustering import reduire_dimensions, clusteriser, visualiser_clusters, sauvegarder_embeddings
from modules.lstm_predictor import entrainer_lstm
import numpy as np


def main():
    print("=" * 50)
    print("  BehaviorDNA — Pipeline d'entraînement")
    print("=" * 50)

    # ── Étape 1 : Charger les données ──────────────────
    print("\n[1/4] Chargement du dataset NSL-KDD...")
    df = charger_dataset('data/KDDTrain+.txt')

    # ── Étape 2 : Extraire les features ───────────────
    print("\n[2/4] Extraction des features...")
    X, y, classes, scaler = extraire_features(df)

    # Échantillon pour aller plus vite sur PC sans GPU
    MAX_SAMPLES = 20000
    if len(X) > MAX_SAMPLES:
        idx = np.random.choice(len(X), MAX_SAMPLES, replace=False)
        X, y = X[idx], y[idx]
        print(f"Échantillon réduit à {MAX_SAMPLES} lignes pour la vitesse")

    # ── Étape 3 : Entraîner l'autoencoder ─────────────
    print("\n[3/4] Entraînement de l'autoencoder...")
    encodeur = entrainer_autoencoder(X, epochs=20)
    embeddings = obtenir_embeddings(encodeur, X)

    # ── Étape 4 : UMAP + clustering ───────────────────
    print("\n[4/4] Réduction UMAP + clustering...")
    embeddings_2d = reduire_dimensions(embeddings)
    cluster_labels = clusteriser(embeddings_2d)

    # Sauvegarder les embeddings 2D pour visualisation
    np.save('models/embeddings_2d.npy', embeddings_2d)
    np.save('models/y_labels.npy', y)
    print("Embeddings sauvegardés dans models/")

    # Sauvegarder les embeddings avec labels pour clustering
    sauvegarder_embeddings(embeddings_2d, y)

    # ── Bonus : Entraîner le LSTM ─────────────────────
    print("\nEntraînement du LSTM...")
    entrainer_lstm(epochs=30)

    print("\n✅ Entraînement terminé. Lance : streamlit run app.py")


if __name__ == '__main__':
    main()
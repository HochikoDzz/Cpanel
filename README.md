# CPanel Hunter Web

Version web de CPanel Hunter. Plus besoin de PyQt6 — tout se passe dans le navigateur.

## Fonctionnalités

- Upload de fichier `.txt` (format: `Domain|User|Password`)
- Scan en temps réel avec affichage live des résultats
- Stats : Total, Success, 2FA, Failed, Remaining
- Toggle pour masquer/afficher les credentials (comme l'original)
- Console log intégrée
- Téléchargement des résultats (Success, 2FA, Trash)
- Bouton Stop pour interrompre le scan

## Installation locale

```bash
pip install -r requirements.txt
python app.py
```

Ouvrir : http://localhost:5000

## Déploiement sur Render

1. Créer un Web Service
2. Connecter ton repo Git
3. Build Command : `pip install -r requirements.txt`
4. Start Command : `gunicorn -w 2 -b 0.0.0.0:$PORT app:app`

> ⚠️ **Important** : Les hébergeurs gratuits (Render Free, InfinityFree) bloquent souvent les requêtes sortantes vers les ports 2082/2083. Pour un usage réel, il te faut un VPS.

## Avertissement

Outil à but éducatif uniquement. N'utilise que sur des systèmes que tu possèdes ou pour lesquels tu as une autorisation explicite.

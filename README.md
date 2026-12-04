# Big Trap — Version sécurisée (base de données + backend)

## Ce qui a changé par rapport à la version précédente

| Avant | Maintenant |
|---|---|
| Tout stocké dans le `localStorage` du navigateur | Tout stocké dans une vraie base PostgreSQL |
| Code PIN admin `1234` en clair dans le code HTML | PIN haché (bcrypt), jamais stocké ni transmis en clair |
| Lien "personnel" (`#usr=...`) encodant le PIN admin et le numéro SIM en base64 dans l'URL | **Supprimé** : c'était une faille — n'importe qui interceptant ce lien récupérait le PIN admin et le numéro du module. Les codes d'accès se transmettent maintenant directement (de vive voix, SMS, etc.), jamais via un lien contenant des secrets |
| Numéro SIM affiché/masqué côté client, mais présent en clair dans le JS | Numéro jamais renvoyé par l'API, sauf à l'admin authentifié qui ressaisit son PIN, et à l'utilisateur actif au moment précis où il déclenche une commande (inévitable : c'est son téléphone qui doit envoyer le SMS) |
| N'importe qui vidant son navigateur perdait tout | Les données vivent dans une base centrale, accessible depuis n'importe quel appareil |

## Architecture

```
Navigateur (frontend/index.html)
        │  HTTPS (cookies httpOnly, sécurisés)
        ▼
Backend Node.js / Express (backend/)
        │  SQL (requêtes paramétrées)
        ▼
PostgreSQL (schema.sql)
```

Le frontend ne contient plus aucune donnée sensible : il appelle l'API, qui seule parle à la base.

## Hébergement gratuit recommandé

- **Backend (API)** → [Render.com](https://render.com), plan gratuit (Web Service).
- **Base de données** → [Supabase](https://supabase.com), plan gratuit.

⚠️ Pourquoi pas la base PostgreSQL gratuite de Render : elle **expire automatiquement 30 jours après sa création**, sans sauvegarde. Supabase ne s'auto-détruit pas (elle se met juste en pause après une semaine d'inactivité, et se réactive en un clic depuis le tableau de bord).

- **Frontend** → Render (Static Site), ou tout autre hébergeur statique gratuit (Netlify, GitHub Pages...), puisque c'est un simple fichier HTML.

## Étapes de déploiement

### 1. Créer la base de données (Supabase)
1. Créez un compte sur supabase.com et un nouveau projet (gratuit).
2. Ouvrez l'éditeur SQL du projet et exécutez le contenu de `backend/schema.sql`.
3. Récupérez l'URL de connexion : *Project Settings → Database → Connection string → URI* (prenez la version "Connection pooling" si proposée).

### 2. Déployer le backend (Render)
1. Mettez le dossier `backend/` dans un dépôt Git (GitHub/GitLab).
2. Sur Render, créez un **Web Service** gratuit pointant vers ce dépôt (racine = `backend`).
3. Build command : `npm install` — Start command : `npm start`.
4. Renseignez les variables d'environnement (copiez `backend/.env.example`) :
   - `DATABASE_URL` : l'URL Supabase récupérée à l'étape 1
   - `PGSSL=true`
   - `JWT_SECRET` : générez une valeur avec `openssl rand -hex 32`
   - `ADMIN_INITIAL_PIN` : un PIN temporaire fort, utilisé une seule fois au premier démarrage
   - `FRONTEND_ORIGIN` : l'URL de votre frontend (étape 3) — vous pouvez la mettre à jour après coup
5. Déployez. Au premier démarrage, le serveur crée automatiquement le compte admin avec ce PIN (haché).

### 3. Déployer le frontend
1. Dans `frontend/index.html`, remplacez la ligne :
   ```js
   const API_BASE = 'https://VOTRE-BACKEND.onrender.com/api';
   ```
   par l'URL réelle de votre backend Render.
2. Déployez ce fichier sur Render (Static Site), Netlify ou GitHub Pages.
3. Retournez dans les variables d'environnement du backend et mettez `FRONTEND_ORIGIN` à jour avec l'URL exacte de ce frontend, puis redéployez le backend.

### 4. Premier accès
1. Ouvrez le site, cliquez sur le cadenas en haut à droite.
2. Entrez le `ADMIN_INITIAL_PIN` choisi à l'étape 2.
3. Allez dans **Récepteur → Modifier le code PIN administrateur**, définissez un PIN définitif que vous seul connaissez.
4. Retirez ensuite `ADMIN_INITIAL_PIN` des variables d'environnement Render (il ne sert plus) et redéployez.
5. Configurez le numéro du module récepteur et la trame de fermeture.
6. Ajoutez vos utilisateurs avec des codes d'accès (de préférence pas uniquement numériques/courts — voir plus bas) et transmettez-leur leur code directement.

## Limites à connaître

- **Mise en veille du backend** : le plan gratuit Render met le service en veille après 15 minutes d'inactivité ; la première requête après une veille prend environ une minute (redémarrage à froid). Sans impact sur les données, juste un délai occasionnel.
- **Numéro du module toujours visible du destinataire final** : par construction (le SMS part du téléphone de l'utilisateur), le numéro est transmis à son navigateur au moment où il appuie sur "Fermer". C'est inhérent à la méthode "SMS natif" et non une régression — c'est bien mieux protégé qu'avant (plus jamais stocké en clair côté client, plus jamais dans un lien partageable). Si vous voulez le masquer complètement, il faudrait faire partir le SMS depuis le serveur via une passerelle SMS payante (Twilio ou équivalent, quelques centimes par SMS) — je peux le faire si besoin.
- **Codes d'accès courts** : un code du type "4589" reste faible contre un bruteforce même avec la limitation de tentatives en place. Préférez des codes plus longs et alphanumériques (ex: `MARC24-7Qk9`).
- **Un seul compte administrateur** : suffisant pour un usage personnel ; dites-le-moi si vous avez besoin de plusieurs admins avec des droits différents.

// Envoi de SMS via l'API OVHcloud (service "SMS"), en appel HTTP direct
// (sans la librairie npm "ovh", qui masque le détail des erreurs renvoyées
// par OVH). Documentation de l'algorithme de signature :
// https://docs.ovhcloud.com/fr/guides/manage-and-operate/api/first-steps

const crypto = require('crypto');

const ENDPOINTS = {
  'ovh-eu': 'https://eu.api.ovh.com/1.0',
  'ovh-us': 'https://api.us.ovhcloud.com/1.0',
  'ovh-ca': 'https://ca.api.ovh.com/1.0',
};

function baseUrl() {
  const key = process.env.OVH_ENDPOINT || 'ovh-eu';
  const url = ENDPOINTS[key];
  if (!url) throw new Error(`OVH_ENDPOINT inconnu : "${key}" (valeurs acceptées : ${Object.keys(ENDPOINTS).join(', ')})`);
  return url;
}

let timeDeltaPromise = null;

// OVH exige un timestamp proche de l'heure de ses propres serveurs : on
// calcule le décalage une seule fois avec l'heure locale du serveur Render.
async function getTimeDelta() {
  if (!timeDeltaPromise) {
    timeDeltaPromise = fetch(`${baseUrl()}/auth/time`)
      .then((res) => res.text())
      .then((text) => {
        const serverTime = parseInt(text, 10);
        return serverTime - Math.floor(Date.now() / 1000);
      })
      .catch(() => 0);
  }
  return timeDeltaPromise;
}

function sign(appSecret, consumerKey, method, fullUrl, bodyStr, timestamp) {
  const base = `${appSecret}+${consumerKey}+${method}+${fullUrl}+${bodyStr}+${timestamp}`;
  return '$1$' + crypto.createHash('sha1').update(base).digest('hex');
}

async function ovhRequest(method, path, body) {
  const appKey = process.env.OVH_APP_KEY;
  const appSecret = process.env.OVH_APP_SECRET;
  const consumerKey = process.env.OVH_CONSUMER_KEY;
  if (!appKey || !appSecret || !consumerKey) {
    throw new Error("Identifiants OVHcloud manquants (variables d'environnement OVH_APP_KEY / OVH_APP_SECRET / OVH_CONSUMER_KEY).");
  }

  const delta = await getTimeDelta();
  const timestamp = Math.floor(Date.now() / 1000) + delta;
  const fullUrl = baseUrl() + path;
  const bodyStr = body ? JSON.stringify(body) : '';

  const signature = sign(appSecret, consumerKey, method, fullUrl, bodyStr, timestamp);

  const res = await fetch(fullUrl, {
    method,
    headers: {
      'Content-Type': 'application/json;charset=utf-8',
      'X-Ovh-Application': appKey,
      'X-Ovh-Consumer': consumerKey,
      'X-Ovh-Timestamp': String(timestamp),
      'X-Ovh-Signature': signature,
    },
    body: bodyStr || undefined,
  });

  let json = null;
  try { json = await res.json(); } catch (e) { /* réponse vide ou non-JSON */ }

  if (!res.ok) {
    const detail = json ? JSON.stringify(json) : `HTTP ${res.status}`;
    throw new Error(`OVH API a refusé la requête ${method} ${path} : ${detail}`);
  }

  return json;
}

let cachedServiceName = null;

// Le nom du service SMS (ex: "sms-xxxxxxx-1") n'a pas besoin d'être fourni :
// on le récupère automatiquement depuis le compte OVHcloud, une seule fois.
async function getServiceName() {
  if (cachedServiceName) return cachedServiceName;
  const services = await ovhRequest('GET', '/sms');
  if (!services || !services.length) {
    throw new Error('Aucun service SMS trouvé sur ce compte OVHcloud.');
  }
  cachedServiceName = services[0];
  return cachedServiceName;
}

async function sendSms(toNumber, message) {
  const serviceName = await getServiceName();
  return ovhRequest('POST', `/sms/${serviceName}/jobs`, {
    message,
    receivers: [toNumber],
    // senderForResponse=true : OVH choisit automatiquement un numéro
    // d'expéditeur capable de recevoir une réponse, sans qu'on ait besoin
    // de déclarer/valider un nom d'expéditeur (sender) au préalable — utile
    // notamment car certains opérateurs bloquent silencieusement les SMS
    // envoyés avec un expéditeur alphanumérique non reconnu.
    noStopClause: true,
    priority: 'high',
    senderForResponse: true,
  });
}

// Nombre de crédits SMS restants dans le forfait OVHcloud.
// GET /sms/{serviceName} renvoie les infos du service, dont "creditsLeft".
async function getRemainingCredits() {
  const serviceName = await getServiceName();
  const details = await ovhRequest('GET', `/sms/${serviceName}`);
  const credits = details && details.creditsLeft;
  if (typeof credits !== 'number') {
    throw new Error("Impossible de lire le nombre de crédits restants dans la réponse OVHcloud (champ 'creditsLeft' introuvable).");
  }
  return credits;
}

// Tailles de packs standards proposées par OVHcloud à la vente
// (cf. https://www.ovhcloud.com/fr/sms/prices/).
const SMS_PACK_SIZES = [100, 500, 1000, 5000, 10000, 50000, 100000, 500000];

// Les tarifs des packs changent rarement : on les garde en mémoire 1 heure
// pour que l'onglet "Crédits" s'affiche instantanément après le premier
// chargement, plutôt que de refaire 8 appels à OVH à chaque ouverture.
const PACK_PRICES_CACHE_MS = 60 * 60 * 1000;
let cachedPackPrices = null;
let cachedPackPricesAt = 0;

// Tarifs en direct des packs SMS via l'API OVHcloud.
// POST /order/sms/{serviceName}/credits renvoie le prix (HT/TTC) pour une
// quantité de crédits donnée, ainsi qu'un lien de commande.
async function getCreditPackPrices() {
  if (cachedPackPrices && (Date.now() - cachedPackPricesAt) < PACK_PRICES_CACHE_MS) {
    return cachedPackPrices;
  }

  const serviceName = await getServiceName();
  // Les 8 paliers sont interrogés en parallèle (plutôt qu'un par un) pour
  // éviter de cumuler les temps d'aller-retour réseau vers l'API OVH.
  const results = await Promise.all(SMS_PACK_SIZES.map(async (quantity) => {
    try {
      const quote = await ovhRequest('POST', `/order/sms/${serviceName}/credits`, { quantity });
      return {
        credits: quantity,
        priceHt: quote && quote.prices && quote.prices.withoutTax ? quote.prices.withoutTax.text : null,
        priceTtc: quote && quote.prices && quote.prices.withTax ? quote.prices.withTax.text : null,
        orderUrl: quote && quote.url ? quote.url : null,
      };
    } catch (e) {
      // Si un palier précis échoue (ex: quantité non proposée par OVH pour
      // ce compte), on l'ignore plutôt que de faire échouer tout le tableau.
      return { credits: quantity, priceHt: null, priceTtc: null, orderUrl: null, error: e.message };
    }
  }));

  cachedPackPrices = results;
  cachedPackPricesAt = Date.now();
  return results;
}

const MOIS_FR = [
  'janvier', 'février', 'mars', 'avril', 'mai', 'juin',
  'juillet', 'août', 'septembre', 'octobre', 'novembre', 'décembre',
];

// Historique de facturation OVHcloud (toutes factures du compte, pas
// seulement SMS) : GET /me/bill renvoie la liste des identifiants de
// factures, puis GET /me/bill/{billId} le détail de chacune (date, montant
// TTC, lien PDF de téléchargement).
const INVOICES_CACHE_MS = 15 * 60 * 1000;
let cachedInvoices = null;
let cachedInvoicesAt = 0;

async function fetchBillDetail(billId) {
  try {
    const bill = await ovhRequest('GET', `/me/bill/${billId}`);
    const date = bill && bill.date ? bill.date : null;
    let label = `Facture OVHcloud`;
    if (date) {
      const d = new Date(date);
      if (!isNaN(d)) label = `Facture OVHcloud – ${MOIS_FR[d.getMonth()]} ${d.getFullYear()}`;
    }
    return {
      billId,
      label,
      date,
      priceTtc: bill && bill.priceWithTax && bill.priceWithTax.text ? bill.priceWithTax.text : null,
      pdfUrl: (bill && (bill.pdfUrl || bill.url)) || null,
    };
  } catch (e) {
    return { billId, label: 'Facture OVHcloud', date: null, priceTtc: null, pdfUrl: null, error: e.message };
  }
}

async function getInvoices() {
  if (cachedInvoices && (Date.now() - cachedInvoicesAt) < INVOICES_CACHE_MS) {
    return cachedInvoices;
  }

  const billIds = await ovhRequest('GET', '/me/bill');
  if (!Array.isArray(billIds) || billIds.length === 0) return [];

  // On ne garde qu'un nombre raisonnable de factures récentes (l'API ne
  // garantissant pas l'ordre de la liste, on prend un peu de marge) et on
  // les récupère par petits groupes plutôt que toutes en même temps, pour
  // éviter d'être limité par OVH ou de dépasser le délai d'attente de Render.
  const idsToFetch = billIds.slice(-24);
  const BATCH_SIZE = 6;
  const details = [];
  for (let i = 0; i < idsToFetch.length; i += BATCH_SIZE) {
    const batch = idsToFetch.slice(i, i + BATCH_SIZE);
    const batchResults = await Promise.all(batch.map(fetchBillDetail));
    details.push(...batchResults);
  }

  details.sort((a, b) => (b.date || '').localeCompare(a.date || ''));

  cachedInvoices = details;
  cachedInvoicesAt = Date.now();
  return details;
}

module.exports = { sendSms, getRemainingCredits, getCreditPackPrices, getInvoices };

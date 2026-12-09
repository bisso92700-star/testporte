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

// Tarifs officiels de secours (relevés sur la page publique OVHcloud), en
// cas d'indisponibilité ponctuelle de l'API pour un palier donné — jamais
// utilisés pour générer une commande, uniquement pour l'affichage.
const FALLBACK_PACK_PRICES = {
  100: { priceHt: '6,00 €', priceTtc: '7,20 €' },
  500: { priceHt: '29,50 €', priceTtc: '35,40 €' },
  1000: { priceHt: '58,00 €', priceTtc: '69,60 €' },
  5000: { priceHt: '280,00 €', priceTtc: '336,00 €' },
  10000: { priceHt: '540,00 €', priceTtc: '648,00 €' },
  50000: { priceHt: '2 600,00 €', priceTtc: '3 120,00 €' },
  100000: { priceHt: '5 000,00 €', priceTtc: '6 000,00 €' },
  500000: { priceHt: '24 500,00 €', priceTtc: '29 400,00 €' },
};

// Les tarifs changent rarement : on garde le résultat 1 heure en mémoire
// pour que l'onglet s'affiche instantanément après le premier chargement.
const PACK_PRICES_CACHE_MS = 60 * 60 * 1000;
let cachedPackPrices = null;
let cachedPackPricesAt = 0;

// Tarifs en direct des packs SMS, en LECTURE SEULE.
//
// IMPORTANT : on utilise ici GET /order/sms/{serviceName}/credits (prix
// uniquement), jamais POST /order/sms/{serviceName}/credits — ce dernier ne
// se contente pas de calculer un prix, il génère réellement un bon de
// commande à chaque appel ("automatically generate SMS purchase orders",
// doc officielle OVH). C'était l'erreur de la version précédente : elle
// créait un bon de commande à chaque ouverture de cet onglet.
//
// La documentation publique d'OVH ne précise pas le format exact de la
// réponse de ce GET (elle décrit seulement celui du POST). On tente donc
// plusieurs formes plausibles pour extraire le prix ; si aucune ne
// correspond, on bascule sur le tarif officiel connu pour ce palier plutôt
// que d'afficher une erreur, et on journalise la réponse brute pour pouvoir
// ajuster si besoin.
function extractPrice(quote) {
  if (!quote) return null;
  const withTax = quote.withTax || (quote.prices && quote.prices.withTax) || quote.priceWithTax;
  const withoutTax = quote.withoutTax || (quote.prices && quote.prices.withoutTax) || quote.priceWithoutTax;
  const ttc = withTax && (withTax.text || withTax);
  const ht = withoutTax && (withoutTax.text || withoutTax);
  if (!ttc && !ht) return null;
  return {
    priceHt: typeof ht === 'string' ? ht : null,
    priceTtc: typeof ttc === 'string' ? ttc : null,
  };
}

async function getCreditPackPrices() {
  if (cachedPackPrices && (Date.now() - cachedPackPricesAt) < PACK_PRICES_CACHE_MS) {
    return cachedPackPrices;
  }

  const serviceName = await getServiceName();
  const results = await Promise.all(SMS_PACK_SIZES.map(async (quantity) => {
    const fallback = FALLBACK_PACK_PRICES[quantity] || { priceHt: null, priceTtc: null };
    try {
      const quote = await ovhRequest('GET', `/order/sms/${serviceName}/credits?quantity=${quantity}`);
      const extracted = extractPrice(quote);
      if (!extracted) {
        console.error(`Format de réponse OVH inattendu pour ${quantity} crédits, réponse brute :`, JSON.stringify(quote));
        return { credits: quantity, ...fallback, live: false };
      }
      return { credits: quantity, ...extracted, live: true };
    } catch (e) {
      console.error(`Prix OVH indisponible pour ${quantity} crédits (repli sur le tarif connu) :`, e.message);
      return { credits: quantity, ...fallback, live: false };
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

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
    sender: process.env.OVH_SMS_SENDER || 'BIGTRAP',
    noStopClause: true,
    priority: 'high',
    senderForResponse: false,
  });
}

module.exports = { sendSms };

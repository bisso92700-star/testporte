const ovhPkg = require('ovh');

let ovhClient = null;
let cachedServiceName = null;

function getClient() {
  if (!ovhClient) {
    ovhClient = ovhPkg({
      endpoint: process.env.OVH_ENDPOINT || 'ovh-eu',
      appKey: process.env.OVH_APP_KEY,
      appSecret: process.env.OVH_APP_SECRET,
      consumerKey: process.env.OVH_CONSUMER_KEY,
    });
  }
  return ovhClient;
}

function requestPromised(method, path, body) {
  return new Promise((resolve, reject) => {
    const callback = (err, result) => {
      if (err) reject(err);
      else resolve(result);
    };
    if (body === undefined) {
      getClient().request(method, path, callback);
    } else {
      getClient().request(method, path, body, callback);
    }
  });
}

// Le nom du compte SMS (ex: "sms-xxxxxxx-1") est récupéré automatiquement
// auprès de l'API puis mis en cache en mémoire pour éviter un appel
// supplémentaire à chaque envoi.
async function getServiceName() {
  if (cachedServiceName) return cachedServiceName;
  const services = await requestPromised('GET', '/sms');
  if (!Array.isArray(services) || services.length === 0) {
    throw new Error('Aucun compte SMS OVHcloud trouvé pour ces identifiants.');
  }
  cachedServiceName = services[0];
  return cachedServiceName;
}

// Envoie un SMS réel via l'API OVHcloud. phoneNumber doit être au format
// international (ex: +33612345678). Lève une erreur si l'envoi échoue ou si
// le numéro est jugé invalide par OVH.
async function sendSms(phoneNumber, message) {
  const serviceName = await getServiceName();
  const result = await requestPromised('POST', `/sms/${serviceName}/jobs`, {
    message,
    receivers: [phoneNumber],
    senderForResponse: false,
  });

  if (result && Array.isArray(result.invalidReceivers) && result.invalidReceivers.length > 0) {
    throw new Error('Numéro de téléphone invalide pour l\'envoi SMS : ' + result.invalidReceivers.join(', '));
  }

  return result;
}

module.exports = { sendSms };

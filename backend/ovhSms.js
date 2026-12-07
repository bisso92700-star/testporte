// Envoi de SMS via l'API OVHcloud (service "SMS").
// Doc utilisée : https://docs.ovhcloud.com/fr/guides/web-cloud/messaging/sms/send-sms-api-nodejs

const OVH = require('ovh');

const ovh = OVH({
  endpoint: process.env.OVH_ENDPOINT || 'ovh-eu',
  appKey: process.env.OVH_APP_KEY,
  appSecret: process.env.OVH_APP_SECRET,
  consumerKey: process.env.OVH_CONSUMER_KEY,
});

function ovhRequest(method, path, body) {
  return new Promise((resolve, reject) => {
    ovh.request(method, path, body || {}, (err, result) => {
      if (err) return reject(err);
      resolve(result);
    });
  });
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
  if (!process.env.OVH_APP_KEY || !process.env.OVH_APP_SECRET || !process.env.OVH_CONSUMER_KEY) {
    throw new Error("Identifiants OVHcloud manquants (variables d'environnement OVH_*).");
  }

  const serviceName = await getServiceName();
  return ovhRequest('POST', `/sms/${serviceName}/jobs`, {
    message,
    receivers: [toNumber],
    noStopClause: true,
    priority: 'high',
    senderForResponse: false,
  });
}

module.exports = { sendSms };

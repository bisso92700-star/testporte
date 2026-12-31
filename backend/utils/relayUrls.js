// Calcule les URLs de flux/contrôle d'un pack à partir de ses identifiants
// caméra (camera_ip/cam_user/cam_pass/rtsp_path), pour que l'admin n'ait
// jamais à les saisir à la main : le relais déployé sur le NAS sait
// retrouver ces mêmes identifiants via GET /api/relay/cameras et sert la
// vidéo/le contrôle sous ces mêmes chemins, indexés par l'id (UUID) du pack.
//
// stream_url / control_url saisis manuellement en base restent prioritaires
// (mode avancé, pour un relais qui ne suit pas ce protocole).

function relayBaseUrl() {
  const base = (process.env.RELAY_BASE_URL || '').trim();
  return base ? base.replace(/\/+$/, '') : '';
}

function computedStreamUrl(pack) {
  if (pack.stream_url) return pack.stream_url;
  const base = relayBaseUrl();
  if (!base || !pack.camera_ip) return null;
  return `${base}/hls/${pack.id}/stream.m3u8`;
}

function computedControlUrl(pack) {
  if (pack.control_url) return pack.control_url;
  const base = relayBaseUrl();
  if (!base || !pack.camera_ip) return null;
  return `${base}/move/${pack.id}`;
}

module.exports = { relayBaseUrl, computedStreamUrl, computedControlUrl };

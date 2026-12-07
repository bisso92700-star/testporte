// Enveloppe une route async : si la promesse échoue (erreur SQL, réseau...),
// l'erreur est transmise à next(err) au lieu de rester une "unhandled
// promise rejection" — ce qui, par défaut, arrête tout le process Node et
// coupe le service pour tout le monde, même pour un incident transitoire.
function asyncHandler(fn) {
  return (req, res, next) => {
    Promise.resolve(fn(req, res, next)).catch(next);
  };
}

module.exports = asyncHandler;

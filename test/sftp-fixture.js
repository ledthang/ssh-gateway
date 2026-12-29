'use strict';
// SFTP unit tests stub the identity primitives; compose them the way
// authorization.humanAccess does so stubs keep controlling each check.
function withHumanAccess(createSftp) {
  return deps =>
    createSftp({
      humanAccess: (actor, identity, permission) =>
        (deps.webAuth.stillActive(actor) &&
          deps.webAuth.scope(actor, permission) &&
          deps.webAuth.canIdentity(actor, identity, permission) &&
          deps.getTarget(identity)) ||
        null,
      ...deps
    });
}
module.exports = { withHumanAccess };

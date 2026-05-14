function publicUser(user) {
  return {
    id: user.id,
    name: user.name,
    email: user.email,
    role: user.role,
    twoFactorEnabled: user.twoFactorEnabled,
    oauthProvider: user.oauthProvider,
    createdAt: user.createdAt,
  };
}

function publicSession(user, token, includeToken = true) {
  return { user: publicUser(user), ...(includeToken ? { token } : {}) };
}

function hideDocumentStorage(doc) {
  return { ...doc, storagePath: undefined };
}

module.exports = { publicUser, publicSession, hideDocumentStorage };

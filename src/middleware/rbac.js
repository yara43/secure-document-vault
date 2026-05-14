function canAccessDoc(user, doc) {
  return user.role === "admin" || user.role === "manager" || doc.ownerId === user.id;
}

module.exports = { canAccessDoc };

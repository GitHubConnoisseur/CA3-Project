module.exports = {
  port: process.env.PORT || 3000,
  bcryptCost: process.env.NODE_ENV === 'test' ? 4 : 10,
};

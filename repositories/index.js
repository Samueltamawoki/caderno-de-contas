// repositories/index.js
const { AppError, withTransaction } = require('./common');

function createRepositories(db) {
  return {
    users: require('./users')(db),
    notebooks: require('./notebooks')(db),
    transactions: require('./transactions')(db),
    recurring: require('./recurring')(db),
    budgets: require('./budgets')(db),
    sessions: require('./sessions')(db),
    withTransaction: (fn) => withTransaction(db, fn),
  };
}

module.exports = { createRepositories, AppError };
/** In-memory stand-in for the MongoDB collection methods MongoRecordStore uses. */
export function createFakeCollection() {
  let documents = [];
  const comparable = (value) => (value instanceof Date ? value.getTime() : value);
  const operators = {
    $gt: (a, b) => a !== null && a > b,
    $gte: (a, b) => a !== null && a >= b,
    $lt: (a, b) => a !== null && a < b,
    $lte: (a, b) => a !== null && a <= b,
    $ne: (a, b) => a !== b
  };
  const matches = (document, filter) => Object.entries(filter).every(([field, condition]) => {
    if (field === '$or') {
      return condition.some((item) => matches(document, item));
    }
    if (field === '$and') {
      return condition.every((item) => matches(document, item));
    }
    const value = comparable(document[field] ?? null);
    if (condition !== null && typeof condition === 'object' && !(condition instanceof Date)) {
      return Object.entries(condition).every(([operator, operand]) => operators[operator](value, comparable(operand)));
    }
    return value === comparable(condition);
  });
  const find = (filter) => documents.filter((document) => matches(document, filter));
  const remove = (document) => { documents = documents.filter((item) => item !== document); };

  return {
    get documents() { return documents; },
    createIndex: async () => 'index',
    findOne: async (filter) => find(filter)[0] ?? null,
    async insertOne(document) {
      if (documents.some(({ key }) => key === document.key)) {
        throw Object.assign(new Error('duplicate key'), { code: 11000 });
      }
      documents.push({ ...document });
    },
    async updateOne(filter, { $set }) {
      const [document] = find(filter);
      Object.assign(document ?? {}, $set);
      return { matchedCount: document ? 1 : 0 };
    },
    async findOneAndDelete(filter) {
      const [document] = find(filter);
      remove(document);
      return document ?? null;
    },
    async deleteOne(filter) {
      const [document] = find(filter);
      remove(document);
      return { deletedCount: document ? 1 : 0 };
    },
    countDocuments: async (filter) => find(filter).length,
    find(filter) {
      let result = find(filter);
      const cursor = {
        sort({ order, key }) {
          result = [...result].sort((a, b) => order * (a.order - b.order) || key * (a.key < b.key ? -1 : 1));
          return cursor;
        },
        limit(count) {
          result = result.slice(0, count);
          return cursor;
        },
        toArray: async () => result
      };
      return cursor;
    }
  };
}

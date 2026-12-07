require('dotenv').config();
const { MongoClient } = require('mongodb');

const url = (process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017').trim();
const client = new MongoClient(url);
const dbName = (process.env.DB_NAME || process.env.DATABASE_NAME || 'dozyvaultdatabase').trim();
let db;
let indexesEnsured = false;

async function ensureIndexes(database) {
    if (indexesEnsured || !database) return;
    indexesEnsured = true;
    try {
        await database.collection('users').createIndex({ email: 1 }, { unique: true });
        await database.collection('vault_items').createIndex({ userId: 1, updatedAt: -1 });
    } catch (err) {
        console.warn('MongoDB index setup warning:', err.message);
    }
}

async function connectDB() {
    if (db) return db;

    try {
        await client.connect();
        console.log('Connected successfully to MongoDB Atlas');
        db = client.db(dbName);
        await ensureIndexes(db);
        return db;
    } catch (err) {
        console.error('MongoDB connection error:', err.message);
        return null;
    }
}

function getDb() {
    return db || null;
}

function getCollection(collectionName = 'vault_items') {
    if (!db) return null;
    return db.collection(collectionName);
}

module.exports = { connectDB, getDb, getCollection, ensureIndexes };

//! A fresh side-table database in a temporary folder, for the laws and lifecycle tests of
//! the durable stores.

#![allow(
    dead_code,
    reason = "each store's tests take the part of this fixture they need"
)]

use std::error::Error;
use std::future::Future;
use std::io;

use fjall::{Database, KeyspaceCreateOptions, PersistMode};
use selo_node::SideTables;
use selo_store_conformance::StoreFixture;
use tempfile::TempDir;

/// A folder that holds one side-table database, removed when the test ends.
pub(crate) struct Folder(TempDir);

impl Folder {
    pub(crate) fn fresh() -> Result<Self, io::Error> {
        tempfile::tempdir().map(Self)
    }

    /// Open the side tables this folder holds, creating them when it holds none.
    pub(crate) async fn open(&self) -> Result<SideTables, Box<dyn Error>> {
        Ok(SideTables::open(self.0.path()).await?)
    }

    /// Remove the first record of the closed table `table`.
    pub(crate) fn remove_the_first_record(&self, table: &str) -> Result<(), Box<dyn Error>> {
        let database = Database::builder(self.0.path()).open()?;
        let records = database.keyspace(table, KeyspaceCreateOptions::default)?;
        let key = records
            .first_key_value()
            .ok_or("the table holds no record")?
            .key()?;
        records.remove(key)?;
        database.persist(PersistMode::SyncAll)?;
        Ok(())
    }

    /// How many records the closed table `table` holds.
    pub(crate) fn record_count(&self, table: &str) -> Result<usize, Box<dyn Error>> {
        let database = Database::builder(self.0.path()).open()?;
        let records = database.keyspace(table, KeyspaceCreateOptions::default)?;
        Ok(records.len()?)
    }

    /// Write one more byte after the last record of the closed table `table`.
    pub(crate) fn lengthen_the_last_record(&self, table: &str) -> Result<(), Box<dyn Error>> {
        let database = Database::builder(self.0.path()).open()?;
        let records = database.keyspace(table, KeyspaceCreateOptions::default)?;
        let (key, record) = records
            .last_key_value()
            .ok_or("the table holds no record")?
            .into_inner()?;
        let lengthened: Vec<u8> = record.iter().copied().chain([0x00]).collect();
        records.insert(key, lengthened)?;
        database.persist(PersistMode::SyncAll)?;
        Ok(())
    }

    /// Move the last record of the closed table `table` under `key`, unchanged.
    pub(crate) fn refile_the_last_record(
        &self,
        table: &str,
        key: Vec<u8>,
    ) -> Result<(), Box<dyn Error>> {
        let database = Database::builder(self.0.path()).open()?;
        let records = database.keyspace(table, KeyspaceCreateOptions::default)?;
        let (filed_under, record) = records
            .last_key_value()
            .ok_or("the table holds no record")?
            .into_inner()?;
        records.remove(filed_under)?;
        records.insert(key, record)?;
        database.persist(PersistMode::SyncAll)?;
        Ok(())
    }

    pub(crate) fn remove(self) -> Result<(), io::Error> {
        self.0.close()
    }
}

/// One store of a fresh side-table database.
pub(crate) struct OnDisk<Store> {
    pub(crate) store: Store,
    pub(crate) tables: SideTables,
    pub(crate) folder: Folder,
}

impl<Store> StoreFixture for OnDisk<Store> {
    type Store = Store;
    type Failure = io::Error;

    fn store(&mut self) -> &mut Store {
        &mut self.store
    }

    fn retire(self) -> impl Future<Output = Result<(), io::Error>> {
        let Self {
            store,
            tables,
            folder,
        } = self;
        drop(store);
        drop(tables);
        std::future::ready(folder.remove())
    }
}

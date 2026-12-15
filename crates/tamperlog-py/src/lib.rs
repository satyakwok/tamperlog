//! The compiled part of the `tamperlog` Python package. The Python layer in
//! `python/tamperlog/__init__.py` turns the JSON strings returned here into
//! dicts.

use pyo3::create_exception;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use tamperlog::{Action, Actor, ChainId, EventTime, EventType, ExportCheck, VerifyReport};

create_exception!(
    _tamperlog,
    TamperlogError,
    PyValueError,
    "A tamperlog error."
);

fn err(e: tamperlog::Error) -> PyErr {
    TamperlogError::new_err(e.to_string())
}

/// HMAC keys, one per epoch. `repr` never shows key bytes.
#[pyclass(module = "tamperlog", name = "KeyRing", from_py_object)]
#[derive(Clone, Default)]
struct KeyRing {
    inner: tamperlog::KeyRing,
}

#[pymethods]
impl KeyRing {
    /// An empty ring.
    #[new]
    fn new() -> Self {
        Self::default()
    }

    /// Parse "1:<hex>,2:<hex>". Keys are at least 32 bytes.
    #[staticmethod]
    fn parse(spec: &str) -> PyResult<Self> {
        Ok(KeyRing {
            inner: tamperlog::KeyRing::parse(spec).map_err(err)?,
        })
    }

    /// Add the key for `epoch` (1 or higher).
    fn add(&mut self, epoch: u32, key: Vec<u8>) -> PyResult<()> {
        self.inner.insert(epoch, key).map_err(err)
    }

    /// The epoch new rows are written with: the highest key epoch, or 0.
    #[getter]
    fn current_epoch(&self) -> u32 {
        self.inner.current_epoch()
    }

    fn __repr__(&self) -> String {
        format!("KeyRing(current_epoch={})", self.inner.current_epoch())
    }
}

/// An in-memory chain.
#[pyclass(module = "tamperlog", name = "Chain")]
struct Chain {
    inner: tamperlog::Chain,
}

#[pymethods]
impl Chain {
    #[new]
    fn new(chain_id: &str, keys: &KeyRing) -> PyResult<Self> {
        let id = ChainId::new(chain_id).map_err(err)?;
        Ok(Chain {
            inner: tamperlog::Chain::new(id, keys.inner.clone()),
        })
    }

    /// The chain id.
    #[getter]
    fn chain_id(&self) -> String {
        self.inner.id().as_str().to_string()
    }

    /// Append one event; returns the stored record as an export line.
    #[pyo3(signature = (event_type, actor, action, payload_json, time=None))]
    fn append(
        &mut self,
        event_type: &str,
        actor: &str,
        action: &str,
        payload_json: &str,
        time: Option<&str>,
    ) -> PyResult<String> {
        let payload: serde_json::Value = serde_json::from_str(payload_json)
            .map_err(|e| TamperlogError::new_err(format!("payload: {e}")))?;
        let mut b = self
            .inner
            .event(EventType::new(event_type).map_err(err)?)
            .actor(Actor::new(actor).map_err(err)?)
            .action(Action::new(action).map_err(err)?)
            .payload(payload);
        if let Some(t) = time {
            b = b.time(EventTime::new(t).map_err(err)?);
        }
        let event = b.build().map_err(err)?;
        Ok(self.inner.append(&event).map_err(err)?.to_json())
    }

    /// Every record, oldest first, as export lines.
    fn records(&self) -> Vec<String> {
        self.inner.records().iter().map(|r| r.to_json()).collect()
    }

    /// An anchors-file line naming the current tip, or None when empty.
    fn anchor(&self) -> Option<String> {
        self.inner.anchor().map(|a| a.to_json())
    }

    /// The chain as a `tamperlog.export` file.
    fn export_jsonl(&self) -> PyResult<String> {
        let mut out = Vec::new();
        self.inner.export_jsonl(&mut out).map_err(err)?;
        String::from_utf8(out).map_err(|e| TamperlogError::new_err(e.to_string()))
    }

    /// Verify, optionally against an anchors file's text; returns the
    /// `tamperlog verify --json` object.
    #[pyo3(signature = (anchors=None))]
    fn verify(&self, anchors: Option<&str>) -> PyResult<String> {
        let anchors = match anchors {
            Some(text) => tamperlog::Anchor::read(text.as_bytes()).map_err(err)?,
            None => Vec::new(),
        };
        let verdict = self.inner.verify_with_anchors(anchors).map_err(err)?;
        Ok(VerifyReport::for_verdict(self.inner.id(), &verdict).to_json())
    }

    fn __len__(&self) -> usize {
        self.inner.records().len()
    }

    fn __repr__(&self) -> String {
        format!(
            "Chain({:?}, rows={})",
            self.inner.id().as_str(),
            self.inner.records().len()
        )
    }
}

/// Verify an export's text the way `tamperlog verify --json` does.
#[pyfunction]
#[pyo3(signature = (export, anchors=None, keys=None, min_epoch=None, chain=None))]
fn verify_export(
    export: &str,
    anchors: Option<&str>,
    keys: Option<&KeyRing>,
    min_epoch: Option<u32>,
    chain: Option<&str>,
) -> String {
    let mut check = ExportCheck::new(keys.map(|k| k.inner.clone()).unwrap_or_default());
    if let Some(text) = anchors {
        match tamperlog::Anchor::read(text.as_bytes()) {
            Ok(a) => check = check.anchors(a),
            Err(e) => return VerifyReport::input_error(None, format!("anchors: {e}")).to_json(),
        }
    }
    if let Some(c) = chain {
        match ChainId::new(c) {
            Ok(id) => check = check.expect_chain(&id),
            Err(e) => return VerifyReport::input_error(None, format!("chain: {e}")).to_json(),
        }
    }
    if let Some(m) = min_epoch {
        check = check.min_epoch(m);
    }
    check.input_name("export").run(export.as_bytes()).to_json()
}

#[pymodule]
fn _tamperlog(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<KeyRing>()?;
    m.add_class::<Chain>()?;
    m.add_function(wrap_pyfunction!(verify_export, m)?)?;
    m.add("TamperlogError", m.py().get_type::<TamperlogError>())?;
    Ok(())
}

use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use threatdeflect_core::context::{classify_file_context, is_trusted_installer_url};
use threatdeflect_core::heuristics::is_secret_like as core_is_secret_like;
use threatdeflect_core::{AnalysisResult, SecretAnalyzer, list_scannable_files_with};

#[pyclass]
struct RustAnalyzer {
    inner: SecretAnalyzer,
}

#[pymethods]
impl RustAnalyzer {
    #[new]
    fn new(rules: &Bound<'_, PyDict>, suspicious_rules: &Bound<'_, PyDict>) -> PyResult<Self> {
        let inner = SecretAnalyzer::new(ordered_rules(rules)?, ordered_rules(suspicious_rules)?)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        Ok(RustAnalyzer { inner })
    }

    fn process_file_content<'py>(
        &self,
        py: Python<'py>,
        content: &str,
        file_path: &str,
        file_name: &str,
    ) -> PyResult<(Bound<'py, PyList>, Bound<'py, PyList>)> {
        let result = self.inner.analyze_content(content, file_path, file_name);
        Ok((
            findings_to_pylist(py, &result)?,
            iocs_to_pylist(py, &result)?,
        ))
    }
}

fn ordered_rules(rules: &Bound<'_, PyDict>) -> PyResult<Vec<(String, String)>> {
    let mut ordered = Vec::with_capacity(rules.len());
    for (id, pattern) in rules.iter() {
        ordered.push((id.extract::<String>()?, pattern.extract::<String>()?));
    }
    Ok(ordered)
}

fn findings_to_pylist<'py>(py: Python<'py>, result: &AnalysisResult) -> PyResult<Bound<'py, PyList>> {
    let findings = PyList::empty(py);
    for f in &result.findings {
        let d = PyDict::new(py);
        d.set_item("description", &f.description)?;
        d.set_item("type", &f.finding_type)?;
        d.set_item("file", &f.file)?;
        d.set_item("match_content", &f.match_content)?;
        d.set_item("confidence", f.confidence)?;
        d.set_item("file_context", f.file_context.as_str())?;
        d.set_item("line", f.line)?;
        findings.append(d)?;
    }
    Ok(findings)
}

fn iocs_to_pylist<'py>(py: Python<'py>, result: &AnalysisResult) -> PyResult<Bound<'py, PyList>> {
    let iocs = PyList::empty(py);
    for i in &result.iocs {
        let d = PyDict::new(py);
        d.set_item("ioc", &i.ioc)?;
        d.set_item("source_file", &i.source_file)?;
        iocs.append(d)?;
    }
    Ok(iocs)
}

#[pyfunction]
#[pyo3(signature = (root, respect_ignore_files = true))]
fn list_files(root: &str, respect_ignore_files: bool) -> PyResult<Vec<OsString>> {
    let files = list_scannable_files_with(Path::new(root), respect_ignore_files)
        .map_err(|e| pyo3::exceptions::PyIOError::new_err(e.to_string()))?;
    Ok(files.into_iter().map(PathBuf::into_os_string).collect())
}

#[pyfunction]
fn is_trusted_installer(url: &str) -> bool {
    is_trusted_installer_url(url)
}

#[pyfunction]
fn is_secret_like(value: &str) -> bool {
    core_is_secret_like(value)
}

#[pyfunction]
fn file_context(path: &str) -> (&'static str, f64) {
    let context = classify_file_context(path);
    (context.as_str(), context.multiplier())
}

#[pymodule]
fn threatdeflect_rs(_py: Python, m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<RustAnalyzer>()?;
    m.add_function(wrap_pyfunction!(list_files, m)?)?;
    m.add_function(wrap_pyfunction!(is_trusted_installer, m)?)?;
    m.add_function(wrap_pyfunction!(is_secret_like, m)?)?;
    m.add_function(wrap_pyfunction!(file_context, m)?)?;
    Ok(())
}

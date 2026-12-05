import { useCallback, useEffect, useState } from "react";
import {
  ShieldCheck, LayoutDashboard, FlaskConical, ShieldAlert,
  BrainCircuit, ChartNoAxesCombined, FolderSearch, FileText,
  Activity, CheckCircle2, AlertTriangle, LockKeyhole,
  Menu, Search, Bell, ChevronRight, ArrowUpRight,
  Network, RefreshCw, Database, LoaderCircle, Server,
  CircleX
} from "lucide-react";

import {
  ResponsiveContainer, BarChart, Bar, XAxis, YAxis,
  CartesianGrid, Tooltip
} from "recharts";

import {
  getOverview, getBenchmarks, getExperiments,
  getAssurance, getEvidence, getReports, getML,
  getEvidenceEntries, inspectEvidence, getHealth, predictML
} from "./api";

import "./index.css";

const navigation = [
  { name: "Overview", icon: LayoutDashboard },
  { name: "TLS Experiments", icon: FlaskConical },
  { name: "Attack Detection", icon: ShieldAlert },
  { name: "Mitigation & Revalidation", icon: RefreshCw },
  { name: "ML Assurance", icon: BrainCircuit },
  { name: "System Health", icon: Activity },
  { name: "Performance Analytics", icon: ChartNoAxesCombined },
  { name: "Evidence Explorer", icon: FolderSearch },
  { name: "Reports", icon: FileText },
];

function App() {
  const [active, setActive] = useState("Overview");
  const [menuOpen, setMenuOpen] = useState(false);
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [lastUpdated, setLastUpdated] = useState(null);

  const loadDashboard = useCallback(async () => {
    setLoading(true);
    setError("");

    try {
      const [
        overview,
        benchmarks,
        experiments,
        assurance,
        evidence,
        reports,
        ml,
        health
      ] = await Promise.all([
        getOverview(),
        getBenchmarks(),
        getExperiments(),
        getAssurance(),
        getEvidence(),
        getReports(),
        getML(),
        getHealth()
      ]);

      setData({
        overview,
        benchmarks,
        experiments,
        assurance,
        evidence,
        reports,
        ml,
        health
      });

      setLastUpdated(new Date());
    } catch (err) {
      setError(err.message || "Unable to connect to the backend.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadDashboard();
  }, [loadDashboard]);

  return (
    <div className="app-shell">
      <aside className={`sidebar ${menuOpen ? "sidebar-open" : ""}`}>
        <div className="brand">
          <div className="brand-icon"><ShieldCheck size={25} /></div>
          <div>
            <h2>HYBRID<span>PQC</span></h2>
            <p>SECURITY ASSURANCE</p>
          </div>
        </div>

        <div className="nav-label">PLATFORM</div>

        <nav>
          {navigation.map(({ name, icon: Icon }) => (
            <button
              key={name}
              className={`nav-item ${active === name ? "active" : ""}`}
              onClick={() => {
                setActive(name);
                setMenuOpen(false);
              }}
            >
              <Icon size={18} />
              <span>{name}</span>
              {active === name && (
                <ChevronRight size={15} className="nav-arrow" />
              )}
            </button>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <div className="system-status">
            <span className={`status-dot ${error ? "amber" : ""}`} />
            <div>
              <strong>{error ? "API Connection Error" : "API Connected"}</strong>
              <small>Historical evidence mode</small>
            </div>
          </div>
          <div className="version">
            HYBRID-PQC PLATFORM <span>v1.0</span>
          </div>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div className="topbar-left">
            <button
              className="mobile-menu"
              onClick={() => setMenuOpen(!menuOpen)}
            >
              <Menu size={21} />
            </button>
            <div>
              <div className="breadcrumb">
                PLATFORM <span>/</span> {active.toUpperCase()}
              </div>
              <h1>{active}</h1>
            </div>
          </div>

          <div className="topbar-right">
            <div className="environment">
              <span className={`status-dot ${error ? "amber" : ""}`} />
              {error ? "API DISCONNECTED" : "API CONNECTED"}
            </div>

            <button
              className="icon-button"
              onClick={loadDashboard}
              title="Refresh project data"
              disabled={loading}
            >
              <RefreshCw size={17} className={loading ? "spin" : ""} />
            </button>

            <div className="avatar">HA</div>
          </div>
        </header>

        <div className="page">
          {error && (
            <div className="error-banner">
              <CircleX size={18} />
              <div>
                <strong>Unable to load project data</strong>
                <p>{error}. Check that FastAPI is running on port 8000.</p>
              </div>
              <button onClick={loadDashboard}>Retry</button>
            </div>
          )}

          {loading && !data ? (
            <div className="loading-screen">
              <LoaderCircle size={35} className="spin" />
              <h3>Loading security evidence</h3>
              <p>Connecting to the Hybrid-PQC API...</p>
            </div>
          ) : data ? (
            <>
              {active === "Overview" && (
                <Overview
                  data={data}
                  lastUpdated={lastUpdated}
                  onNavigate={setActive}
                />
              )}

              {active === "TLS Experiments" && (
                <ExperimentsPage data={data.experiments} />
              )}

              {active === "Attack Detection" && (
                <AttackPage data={data.assurance} />
              )}

              {active === "Mitigation & Revalidation" && (
                <MitigationPage data={data.assurance} />
              )}

              {active === "ML Assurance" && (
                <MLPage data={data.ml} assurance={data.assurance} />
              )}

              {active === "System Health" && (
                <SystemHealthPage data={data.health} />
              )}

              {active === "Performance Analytics" && (
                <PerformancePage data={data.benchmarks} />
              )}

              {active === "Evidence Explorer" && (
                <EvidencePage data={data.evidence} />
              )}

              {active === "Reports" && (
                <ReportsPage data={data.reports} />
              )}
            </>
          ) : (
            <div className="loading-screen">
              <AlertTriangle size={30} />
              <h3>No dashboard data available</h3>
              <button className="back-button" onClick={loadDashboard}>
                Try again
              </button>
            </div>
          )}

          <footer className="footer">
            <span>HYBRID-PQC SECURITY ASSURANCE PLATFORM</span>
            <span>
              {lastUpdated
                ? `LAST API UPDATE: ${lastUpdated.toLocaleTimeString()}`
                : "PHASE 14 · DASHBOARD"}
            </span>
          </footer>
        </div>
      </main>
    </div>
  );
}

function Metric({ icon: Icon, label, value, sub, color }) {
  return (
    <div className="metric-card">
      <div className={`metric-icon ${color}`}>
        <Icon size={19} />
      </div>
      <div className="metric-label">{label}</div>
      <div className="metric-value">{value ?? "—"}</div>
      <div className="metric-sub">{sub}</div>
    </div>
  );
}

function Overview({ data, lastUpdated, onNavigate }) {
  const { overview, benchmarks, experiments, evidence, ml } = data;

  const phase9 = overview.phase9.metrics || {};
  const phase12 = overview.phase12;
  const phase13 = overview.phase13;

  const chartData = benchmarks.modes.map((item) => ({
    name: item.mode.toUpperCase(),
    mean: item.mean_latency_ms
  }));

  const evidenceHealthy =
    evidence.verified === evidence.inventory_entries &&
    evidence.missing === 0 &&
    evidence.mismatches === 0 &&
    evidence.unsafe_paths_skipped === 0;

  return (
    <>
      <section className="welcome-row">
        <div>
          <div className="eyebrow">SECURITY ASSURANCE / CONTROL CENTER</div>
          <h2>Protocol Security Overview</h2>
          <p>
            Historical hybrid post-quantum TLS experiments and validation evidence.
          </p>
        </div>
        <div className="historical-tag">
          <Database size={15} /> HISTORICAL DATA
        </div>
      </section>

      <section className="metric-grid">
        <Metric
          icon={CheckCircle2}
          label="Benchmark Success"
          value={`${phase13.validated_successes}/${phase13.measurement_attempts}`}
          sub="Phase 13 validated measurements"
          color="green"
        />
        <Metric
          icon={ShieldAlert}
          label="Attack Detection"
          value={`${phase9.attack_detection_rate_percent ?? "—"}%`}
          sub="Phase 9 detection rate"
          color="blue"
        />
        <Metric
          icon={RefreshCw}
          label="Mitigation Effective"
          value={`${phase9.revalidation_effectiveness_rate_percent ?? "—"}%`}
          sub="Phase 9 revalidation effectiveness"
          color="purple"
        />
        <Metric
          icon={LockKeyhole}
          label="Evidence Integrity"
          value={`${evidence.verified}/${evidence.inventory_entries}`}
          sub={`${evidence.missing} missing · ${evidence.mismatches} mismatches`}
          color="cyan"
        />
      </section>

      <section className="content-grid">
        <div className="panel performance-panel">
          <div className="panel-heading">
            <div>
              <div className="eyebrow">PHASE 13 / BENCHMARK</div>
              <h3>Protocol Latency Comparison</h3>
              <p>Mean client elapsed time · milliseconds</p>
            </div>
            <span className="panel-tag">
              {phase13.measurement_attempts} MEASUREMENTS
            </span>
          </div>

          <div className="chart-area">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={chartData}
                margin={{ top: 12, right: 12, left: -15, bottom: 4 }}
              >
                <CartesianGrid
                  strokeDasharray="3 3"
                  stroke="#263447"
                  vertical={false}
                />
                <XAxis
                  dataKey="name"
                  stroke="#8291a7"
                  tickLine={false}
                  axisLine={false}
                />
                <YAxis
                  stroke="#8291a7"
                  tickLine={false}
                  axisLine={false}
                />
                <Tooltip
                  contentStyle={{
                    background: "#111c2b",
                    border: "1px solid #304157",
                    borderRadius: 9
                  }}
                  formatter={(value) => [`${value} ms`, "Mean latency"]}
                />
                <Bar
                  dataKey="mean"
                  name="Mean latency"
                  fill="#4b91ff"
                  radius={[5, 5, 0, 0]}
                  barSize={42}
                />
              </BarChart>
            </ResponsiveContainer>
          </div>

          <div className="chart-footnote">
            {benchmarks.latency_scope}
          </div>
        </div>

        <div className="panel assurance-panel">
          <div className="panel-heading">
            <div>
              <div className="eyebrow">PHASE 12 / INTEGRATION</div>
              <h3>Assurance Results</h3>
              <p>Latest deterministic policy evaluation</p>
            </div>
            <Activity size={19} className="muted-icon" />
          </div>

          <div className="assurance-stat">
            <div className="assurance-number">
              {phase12.assurance_pass} <span>PASS</span>
            </div>
            <div className="progress-track">
              <div style={{
                width: `${phase12.records ? phase12.assurance_pass / phase12.records * 100 : 0}%`
              }} />
            </div>
            <small>Baseline assurance</small>
          </div>

          <div className="assurance-stat">
            <div className="assurance-number">
              {phase12.policy_violations} <span>VIOLATIONS</span>
            </div>
            <div className="progress-track warning">
              <div style={{
                width: `${phase12.records ? phase12.policy_violations / phase12.records * 100 : 0}%`
              }} />
            </div>
            <small>Confirmed policy violations</small>
          </div>

          <div className="assurance-stat">
            <div className="assurance-number">
              {phase12.mitigation_effective} <span>REVALIDATED</span>
            </div>
            <div className="progress-track success">
              <div style={{
                width: `${phase12.records ? phase12.mitigation_effective / phase12.records * 100 : 0}%`
              }} />
            </div>
            <small>Mitigation effectiveness</small>
          </div>

          <div className="notice">
            <AlertTriangle size={16} />
            ML advisory unavailable. Policy decisions remain deterministic.
          </div>
        </div>
      </section>

      <section className="content-grid lower-grid">
        <div className="panel table-panel">
          <div className="panel-heading">
            <div>
              <div className="eyebrow">EXPERIMENT RECORDS</div>
              <h3>Recent Security Experiments</h3>
            </div>
            <button
              className="text-action"
              onClick={() => onNavigate("TLS Experiments")}
            >
              View all <ArrowUpRight size={14} />
            </button>
          </div>
          <ExperimentTable rows={experiments.phase9.slice(0, 6)} />
        </div>

        <div className="panel ml-panel">
          <div className="panel-heading">
            <div>
              <div className="eyebrow">PHASE 11 / MACHINE LEARNING</div>
              <h3>ML Assurance</h3>
            </div>
            <BrainCircuit size={20} className="muted-icon" />
          </div>

          <div className="ml-status">
            <span className="status-dot green" />
            INFERENCE API READY
          </div>

          <p>
            Phase 11 research and saved model diagnostics are available.
            Feature Set C inference is operational through FastAPI.
            Automatic TLS feature extraction and live traffic detection
            are still under development.
          </p>

          <div className="ml-divider" />

          <div className="ml-detail">
            <span>Saved models loaded</span>
            <strong className="green-text">
              {(ml?.models || []).filter(
                model => model.load_status === "SUCCESS"
              ).length}/{(ml?.models || []).length}
            </strong>
          </div>

          <div className="ml-detail">
            <span>Primary model</span>
            <strong>
              {ml?.primary_model?.replace("best_model_", "").replace(".joblib", "") || "—"}
            </strong>
          </div>

          <div className="ml-detail">
            <span>Feature extraction</span>
            <strong className="amber-text">
              {ml?.runtime?.feature_extraction || "NOT VERIFIED"}
            </strong>
          </div>

          <div className="ml-detail">
            <span>Supplied-vector inference</span>
            <strong className="green-text">API READY</strong>
          </div>

          <div className="ml-detail">
            <span>Policy override</span>
            <strong>NONE</strong>
          </div>

          <button
            className="text-action"
            onClick={() => onNavigate("ML Assurance")}
          >
            View ML research <ArrowUpRight size={14} />
          </button>
        </div>
      </section>

      <div className="api-source">
        <Database size={14} />
        Data loaded from local FastAPI · Phase 9, 12 and 13 evidence
        {lastUpdated && ` · Updated ${lastUpdated.toLocaleTimeString()}`}
        {evidenceHealthy ? " · Integrity verified" : " · Integrity issue detected"}
      </div>
    </>
  );
}

function ExperimentTable({ rows }) {
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>RUN ID</th>
            <th>SCENARIO</th>
            <th>ALGORITHM</th>
            <th>RESULT</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((item, index) => (
            <tr key={item.run_id || index}>
              <td className="mono">{item.run_id}</td>
              <td>{item.scenario || item.category}</td>
              <td>{item.key_exchange || item.observed_key_exchange || "—"}</td>
              <td>
                <span className={`result ${
                  ["PASS", "DETECTED"].includes(item.status) ? "pass" : "detected"
                }`}>
                  {item.status || item.detection || "—"}
                </span>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function ExperimentsPage({ data }) {
  const records = data.phase9 || [];
  const assurance = data.phase12 || [];

  const baseline = records.filter(row => row.category === "baseline");
  const attacks = records.filter(row => row.category === "attack");
  const mitigations = records.filter(row => row.category === "mitigation");
  const revalidations = records.filter(row => row.category === "revalidation");

  const baselinePassed = baseline.filter(row => row.status === "PASS").length;
  const attacksDetected = attacks.filter(row => row.detection === "DETECTED").length;
  const mitigationsApplied = mitigations.filter(row => row.status === "APPLIED").length;
  const revalidationsEffective = revalidations.filter(row => row.status === "EFFECTIVE").length;

  return (
    <Module
      title="TLS Experiment Monitoring"
      subtitle="Consolidated view of recorded TLS experiments and security assurance decisions."
    >
      <div className="welcome-row">
        <div>
          <div className="eyebrow">EXPERIMENT EXECUTION RECORDS</div>
          <p>Phase 9 security testing and Phase 12 assurance evidence</p>
        </div>
        <span className="historical-tag">HISTORICAL EVIDENCE</span>
      </div>

      <section className="metric-grid">
        <Metric
          icon={FlaskConical}
          label="Baseline TLS Runs"
          value={`${baselinePassed}/${baseline.length}`}
          sub="Successful classical, PQC and hybrid runs"
          color="blue"
        />
        <Metric
          icon={ShieldAlert}
          label="Attacks Detected"
          value={`${attacksDetected}/${attacks.length}`}
          sub="Downgrade, fallback and negotiation"
          color="purple"
        />
        <Metric
          icon={RefreshCw}
          label="Mitigations Applied"
          value={`${mitigationsApplied}/${mitigations.length}`}
          sub="Recorded policy enforcement actions"
          color="cyan"
        />
        <Metric
          icon={CheckCircle2}
          label="Revalidations Effective"
          value={`${revalidationsEffective}/${revalidations.length}`}
          sub="Recorded mitigation verification"
          color="green"
        />
      </section>

      <div className="notice">
        <AlertTriangle size={17} />
        This page displays historical experiment evidence. It does not execute
        new TLS tests or represent live network monitoring.
      </div>

      <div className="panel table-panel">
        <div className="panel-heading">
          <div>
            <div className="eyebrow">PHASE 9</div>
            <h3>Security Experiment Activity</h3>
            <p>Baseline, attack, mitigation and revalidation records</p>
          </div>
          <span className="panel-tag">{records.length} RECORDS</span>
        </div>
        <ExperimentTable rows={records} />
      </div>

      <div className="panel table-panel">
        <div className="panel-heading">
          <div>
            <div className="eyebrow">PHASE 12</div>
            <h3>Security Assurance Decisions</h3>
            <p>{data.phase12_session}</p>
          </div>
          <span className="panel-tag">{assurance.length} RECORDS</span>
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>RUN ID</th>
                <th>EXPECTED EXCHANGE</th>
                <th>OBSERVED EXCHANGE</th>
                <th>DECISION</th>
                <th>ML STATUS</th>
              </tr>
            </thead>
            <tbody>
              {assurance.map((row) => (
                <tr key={row.run_id}>
                  <td className="mono">{row.run_id}</td>
                  <td>{row.expected_key_exchange || "—"}</td>
                  <td>{row.observed_key_exchange || "—"}</td>
                  <td>{row.final_security_decision}</td>
                  <td>{row.ml_status}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </Module>
  );
}

function AttackPage({ data }) {
  const attacks = data.phase9.attacks || {};
  const rows = attacks.results || [];

  return (
    <Module title="Attack Detection"
      subtitle="Downgrade, fallback and negotiation attack evidence from Phase 9.">
      <section className="metric-grid">
        <Metric icon={ShieldAlert} label="Scenarios Tested"
          value={attacks.scenarios_tested} sub="Phase 9 attack scenarios" color="blue" />
        <Metric icon={CheckCircle2} label="Scenarios Detected"
          value={attacks.scenarios_detected} sub="Confirmed detections" color="green" />
        <Metric icon={Activity} label="Detection Rate"
          value={`${attacks.detection_rate_percent ?? "—"}%`}
          sub="Recorded detection rate" color="purple" />
      </section>
      <div className="panel table-panel">
        <h3>Attack Evidence</h3>
        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>RUN</th><th>SCENARIO</th><th>OBSERVED EXCHANGE</th><th>FINDING</th><th>STATUS</th></tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <tr key={row.run_id}>
                  <td className="mono">{row.run_id}</td>
                  <td>{row.scenario}</td>
                  <td>{row.observed_key_exchange}</td>
                  <td>{row.finding}</td>
                  <td><span className="result detected">{row.detection}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </Module>
  );
}

function MitigationPage({ data }) {
  const mitigation = data.phase9.mitigation || {};
  const revalidation = data.phase9.revalidation || {};

  return (
    <Module title="Mitigation & Revalidation"
      subtitle="Recorded mitigation application and revalidation evidence.">
      <section className="metric-grid">
        <Metric icon={ShieldCheck} label="Mitigation Application"
          value={`${mitigation.application_rate_percent ?? "—"}%`}
          sub="Phase 9 recorded rate" color="green" />
        <Metric icon={RefreshCw} label="Revalidation Effectiveness"
          value={`${revalidation.effectiveness_rate_percent ?? "—"}%`}
          sub="Phase 9 recorded rate" color="purple" />
      </section>
      <div className="panel">
        <div className="eyebrow">PHASE 12</div>
        <h3>Revalidation Records</h3>
        <p className="muted-copy">
          Latest Phase 12 decisions are available in the TLS Experiments module.
        </p>
        <div className="ml-detail">
          <span>Effective revalidations</span>
          <strong className="green-text">{data.phase12.records.filter(
            r => r.final_security_decision === "MITIGATION_EFFECTIVE"
          ).length}</strong>
        </div>
      </div>
    </Module>
  );
}

function MLPage({ data, assurance }) {
  if (!data) {
    return (
      <Module title="ML Assurance" subtitle="Phase 11 research results">
        <div className="panel">ML research data is unavailable.</div>
      </Module>
    );
  }

  const selected = data.selected_model_test_results || [];
  const cv = data.scenario_group_cv || [];
  const comparisons = data.validation_model_comparison || [];
  const thresholds = data.threshold_results || [];
  const importance = (data.feature_importance || [])
    .filter((item) => Number(item.importance) > 0)
    .slice(0, 8)
    .map((item) => ({
      feature: item.feature,
      importance: Number((Number(item.importance) * 100).toFixed(3))
    }));

  const primary = selected.find((item) => item.Feature_Set === "C") || {};
  const runtime = data.runtime || {};
  const rawPhase12Status = assurance?.phase12?.ml_status;
  const phase12Statuses = Array.isArray(rawPhase12Status)
    ? rawPhase12Status
    : rawPhase12Status
      ? [String(rawPhase12Status)]
      : ["ML_UNAVAILABLE"];

  const percent = (value) =>
    value === undefined || value === null || value === ""
      ? "—"
      : `${(Number(value) * 100).toFixed(2)}%`;

  const number = (value, digits = 3) =>
    value === undefined || value === null || value === ""
      ? "—"
      : Number(value).toFixed(digits);

  return (
    <Module
      title="ML Assurance"
      subtitle="Phase 11 offline model evaluation, diagnostics and runtime integration status."
    >
      <section className="metric-grid">
        <Metric
          icon={CheckCircle2}
          label="Models Loaded"
          value={`${(data.models || []).filter(m => m.load_status === "SUCCESS").length}/5`}
          sub="Saved model artifacts"
          color="green"
        />
        <Metric
          icon={BrainCircuit}
          label="Primary Model"
          value="Feature C"
          sub="Gradient Boosting"
          color="blue"
        />
        <Metric
          icon={Database}
          label="Input Features"
          value={data.models?.find(m => m.filename === data.primary_model)?.feature_count ?? 13}
          sub="Conservative feature set"
          color="purple"
        />
        <Metric
          icon={AlertTriangle}
          label="Runtime Inference"
          value="API Ready"
          sub="Supplied-vector inference"
          color="green"
        />
      </section>

      <MLInferencePanel />

      <div className="panel">
        <div className="panel-heading">
          <div>
            <div className="eyebrow">RUNTIME INTEGRATION</div>
            <h3>Model and Advisory Status</h3>
          </div>
          <span className="result pass">INFERENCE_API_READY</span>
        </div>

        <p className="muted-copy">
          The Feature Set C Gradient Boosting model is available through
          the FastAPI prediction endpoint. Supplied-vector inference is
          operational. Automatic TLS feature extraction and live traffic
          detection remain under development. ML does not override
          deterministic policy decisions.
        </p>

        <div className="ml-divider" />
        <div className="ml-detail">
          <span>Offline research</span>
          <strong className="green-text">{data.research_status}</strong>
        </div>
        <div className="ml-detail">
          <span>Model artifacts</span>
          <strong className="green-text">{runtime.model_artifacts_loadable ? "LOADABLE" : "NOT VERIFIED"}</strong>
        </div>
        <div className="ml-detail">
          <span>Feature extraction</span>
          <strong className="amber-text">{runtime.feature_extraction}</strong>
        </div>
        <div className="ml-detail">
          <span>Live inference</span>
          <strong className="amber-text">{runtime.live_inference}</strong>
        </div>
        <div className="ml-detail">
          <span>Phase 12 recorded ML status</span>
          <strong className="amber-text">{phase12Statuses.join(", ")}</strong>
        </div>
      </div>

      <div className="panel">
        <div className="panel-heading">
          <div>
            <div className="eyebrow">PRIMARY MODEL / FEATURE SET C</div>
            <h3>Selected Model Test Results</h3>
          </div>
          <span className="result pass">OFFLINE EVALUATION</span>
        </div>

        <div className="metric-grid">
          <Metric icon={CheckCircle2} label="Precision" value={percent(primary.Test_Precision)} sub="Test split" color="green" />
          <Metric icon={Activity} label="Recall" value={percent(primary.Test_Recall)} sub="Test split" color="blue" />
          <Metric icon={ChartNoAxesCombined} label="F1 Score" value={number(primary.Test_F1)} sub="Test split" color="purple" />
          <Metric icon={ShieldCheck} label="PR-AUC" value={number(primary.Test_PR_AUC)} sub="Test split" color="cyan" />
        </div>

        <p className="muted-copy">
          These values reproduce the selected-model test results at the
          experiment's recorded test threshold of 0.5. See the threshold
          evaluation table below for the separately recorded validation-selected
          threshold results.
        </p>
      </div>

      <div className="panel">
        <div className="panel-heading">
          <div>
            <div className="eyebrow">MODEL DIAGNOSTICS</div>
            <h3>Saved Model Inventory</h3>
          </div>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>MODEL ARTIFACT</th>
                <th>TYPE</th>
                <th>FEATURES</th>
                <th>CLASSES</th>
                <th>LOAD STATUS</th>
              </tr>
            </thead>
            <tbody>
              {(data.models || []).map((model) => (
                <tr key={model.filename}>
                  <td>{model.filename}</td>
                  <td>{model.type}</td>
                  <td>{model.feature_count}</td>
                  <td>{(model.classes || []).join(", ")}</td>
                  <td><span className="green-text">{model.load_status}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="panel performance-panel">
        <div className="panel-heading">
          <div>
            <div className="eyebrow">FEATURE SET C / GRADIENT BOOSTING</div>
            <h3>Feature Importance</h3>
          </div>
        </div>
        <div className="chart-area">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={importance} layout="vertical" margin={{ left: 25, right: 20 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#263447" horizontal={false} />
              <XAxis type="number" stroke="#8291a7" unit="%" />
              <YAxis type="category" dataKey="feature" width={190} stroke="#8291a7" tick={{ fontSize: 10 }} />
              <Tooltip
                contentStyle={{ background: "#111c2b", border: "1px solid #304157" }}
                formatter={(value) => [`${value}%`, "Importance"]}
              />
              <Bar dataKey="importance" fill="#4b91ff" radius={[0, 5, 5, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
        <p className="muted-copy">
          Importance values are extracted from the loaded Feature Set C model.
          They describe model-relative feature contribution, not causal influence.
        </p>
      </div>

      <div className="panel">
        <div className="panel-heading">
          <div>
            <div className="eyebrow">GENERALIZATION CHECK</div>
            <h3>Scenario-Group Cross-Validation</h3>
          </div>
          <span className="result detected">FOLD VARIATION</span>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>FOLD</th>
                <th>SCENARIOS</th>
                <th>RECORDS</th>
                <th>PRECISION</th>
                <th>RECALL</th>
                <th>F1</th>
                <th>PR-AUC</th>
                <th>ROC-AUC</th>
              </tr>
            </thead>
            <tbody>
              {cv.map((row) => (
                <tr key={row.fold}>
                  <td>{row.fold}</td>
                  <td>{row.scenarios}</td>
                  <td>{row.records}</td>
                  <td>{number(row.precision)}</td>
                  <td>{number(row.recall)}</td>
                  <td>{number(row.f1)}</td>
                  <td>{number(row.pr_auc)}</td>
                  <td>{number(row.roc_auc)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="muted-copy">
          The five scenario-held-out folds show substantial variation.
          Strong single-split test results should therefore not be interpreted
          as proof of consistent generalization to unseen scenarios.
        </p>
      </div>

      <div className="panel">
        <div className="panel-heading">
          <div>
            <div className="eyebrow">MODEL SELECTION</div>
            <h3>Validation Model Comparison</h3>
          </div>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>FEATURE SET</th>
                <th>MODEL</th>
                <th>PR-AUC</th>
                <th>ROC-AUC</th>
                <th>F1</th>
              </tr>
            </thead>
            <tbody>
              {comparisons.map((row, index) => (
                <tr key={`${row.Feature_Set}-${row.Model}-${index}`}>
                  <td>{row.Feature_Set}</td>
                  <td>{row.Model}</td>
                  <td>{number(row.Validation_PR_AUC)}</td>
                  <td>{number(row.Validation_ROC_AUC)}</td>
                  <td>{number(row.Validation_F1)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="panel">
        <div className="panel-heading">
          <div>
            <div className="eyebrow">OPERATING POINTS</div>
            <h3>Validation-Selected Threshold Results</h3>
          </div>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>SET</th>
                <th>SPLIT</th>
                <th>THRESHOLD</th>
                <th>PRECISION</th>
                <th>RECALL</th>
                <th>F1</th>
                <th>PR-AUC</th>
              </tr>
            </thead>
            <tbody>
              {thresholds.map((row, index) => (
                <tr key={`${row.feature_set}-${row.evaluation_split}-${index}`}>
                  <td>{row.feature_set}</td>
                  <td>{row.evaluation_split}</td>
                  <td>{number(row.threshold, 4)}</td>
                  <td>{number(row.precision)}</td>
                  <td>{number(row.recall)}</td>
                  <td>{number(row.f1)}</td>
                  <td>{number(row.pr_auc)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="panel">
        <div className="eyebrow">ABLATION STUDY</div>
        <h3>Without Traffic-Volume Features</h3>
        <pre className="ml-report-text">
          {data.ablation?.without_traffic_volume || "Ablation report unavailable."}
        </pre>
      </div>

      <div className="panel">
        <div className="eyebrow">EXPERIMENT LIMITATIONS</div>
        <h3>Research Interpretation</h3>
        <p className="muted-copy">
          {data.experiment_summary?.warning ||
            "Review dataset limitations and scenario-level validation before interpreting model performance."}
        </p>
        <p className="muted-copy">
          This page presents offline research evidence. It does not represent
          real-time traffic classification or live threat detection.
        </p>
      </div>
    </Module>
  );
}

function MLInferencePanel() {
  const [features, setFeatures] = useState({
    e2c_total_bytes: 1500,
    e4_entropy_h: 4.5,
    e6b_flow_duration_ms: 120,
    e2_client_record_len: 512,
    e3_cert_parsed: 1,
    "e1_alg_suite_Unknown(0x11eb)": 0,
    "e1_alg_suite_Unknown(0x11ec)": 0,
    e1_alg_suite_mlkem1024: 0,
    e1_alg_suite_mlkem768: 1,
    e1_alg_suite_x25519: 0,
    e1_alg_suite_nan: 0,
    "e8_proto_context_TLSv1.2_or_older": 0,
    "e8_proto_context_TLSv1.3": 1
  });

  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const handleChange = (key, value) => {
    setFeatures(current => ({
      ...current,
      [key]: value === "" ? "" : Number(value)
    }));
  };

  const handleSubmit = async (event) => {
    event.preventDefault();
    setLoading(true);
    setError("");
    setResult(null);

    try {
      const prediction = await predictML(features);
      setResult(prediction);
    } catch (err) {
      setError(err.message || "Prediction request failed.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="panel">
      <div className="panel-heading">
        <div>
          <div className="eyebrow">LIVE API / FEATURE SET C</div>
          <h3>ML Anomaly Prediction</h3>
        </div>
        <span className="result pass">MODEL AVAILABLE</span>
      </div>

      <p className="muted-copy">
        Enter the 13 Feature Set C values and submit them to the
        Gradient Boosting inference API. Initial values are synthetic
        demonstration data, not captured network traffic.
      </p>

      <form onSubmit={handleSubmit}>
        <div style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))",
          gap: "14px",
          marginTop: "18px"
        }}>
          {Object.entries(features).map(([key, value]) => (
            <label key={key} style={{
              display: "flex",
              flexDirection: "column",
              gap: "6px",
              color: "#aebbd0",
              fontSize: "12px"
            }}>
              {key}
              <input
                type="number"
                step="any"
                required
                value={value}
                onChange={event => handleChange(key, event.target.value)}
                style={{
                  width: "100%",
                  padding: "10px",
                  borderRadius: "6px",
                  border: "1px solid #304157",
                  background: "#111c2b",
                  color: "#ffffff"
                }}
              />
            </label>
          ))}
        </div>

        <button
          type="submit"
          disabled={loading}
          style={{
            marginTop: "20px",
            padding: "11px 20px",
            border: "none",
            borderRadius: "6px",
            background: loading ? "#52647b" : "#2878e5",
            color: "#ffffff",
            cursor: loading ? "wait" : "pointer",
            fontWeight: 600
          }}
        >
          {loading ? "Analyzing..." : "Run ML Prediction"}
        </button>
      </form>

      {error && (
        <div className="panel" style={{ marginTop: "18px" }}>
          <strong className="amber-text">Prediction Error</strong>
          <p>{error}</p>
        </div>
      )}

      {result && (
        <div className="panel" style={{ marginTop: "18px" }}>
          <div className="panel-heading">
            <h3>Prediction Result</h3>
            <span className={`result ${
              result.classification === "ANOMALY" ? "detected" : "pass"
            }`}>
              {result.classification}
            </span>
          </div>

          <div className="metric-grid">
            <Metric
              icon={BrainCircuit}
              label="Anomaly Probability"
              value={`${(result.anomaly_probability * 100).toFixed(2)}%`}
              sub="Model output"
              color="purple"
            />
            <Metric
              icon={ShieldCheck}
              label="Prediction"
              value={result.prediction}
              sub={result.classification}
              color="blue"
            />
            <Metric
              icon={Database}
              label="Features"
              value={result.feature_count}
              sub={`Feature Set ${result.feature_set}`}
              color="cyan"
            />
          </div>

          <div className="ml-detail">
            <span>Model status</span>
            <strong className="green-text">{result.model_status}</strong>
          </div>
          <div className="ml-detail">
            <span>Inference scope</span>
            <strong>{result.inference_scope}</strong>
          </div>
          <div className="ml-detail">
            <span>Live traffic detection</span>
            <strong className="amber-text">
              {result.live_traffic_detection ? "ENABLED" : "NOT CONNECTED"}
            </strong>
          </div>
          <div className="ml-detail">
            <span>Policy authority</span>
            <strong>{result.policy_authority}</strong>
          </div>
        </div>
      )}

      <p className="muted-copy" style={{ marginTop: "14px" }}>
        ML output is advisory. Deterministic security policy remains
        authoritative. Supplied-vector inference is not live traffic detection.
      </p>
    </div>
  );
}

function PerformancePage({ data }) {
  const chartData = data.modes.map((item) => ({
    name: item.mode.toUpperCase(),
    mean: item.mean_latency_ms,
    median: item.median_latency_ms,
    p95: item.p95_latency_ms
  }));

  return (
    <Module title="Performance Analytics"
      subtitle={`Benchmark session: ${data.session}`}>
      <div className="panel performance-panel">
        <div className="panel-heading">
          <div>
            <div className="eyebrow">PHASE 13 / 90 MEASUREMENTS</div>
            <h3>Mean Latency by Configuration</h3>
          </div>
        </div>
        <div className="chart-area">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={chartData}>
              <CartesianGrid strokeDasharray="3 3" stroke="#263447" vertical={false} />
              <XAxis dataKey="name" stroke="#8291a7" />
              <YAxis stroke="#8291a7" />
              <Tooltip
                contentStyle={{ background: "#111c2b", border: "1px solid #304157" }}
                formatter={(value) => [`${value} ms`, ""]}
              />
              <Bar dataKey="mean" fill="#4b91ff" radius={[5, 5, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
        <div className="chart-footnote">{data.latency_scope}</div>
      </div>

      <div className="panel table-panel">
        <h3>Detailed Benchmark Statistics</h3>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>MODE</th><th>ATTEMPTS</th><th>SUCCESS</th>
                <th>MEAN MS</th><th>MEDIAN MS</th><th>P95 MS</th>
                <th>MEAN PCAP BYTES</th>
              </tr>
            </thead>
            <tbody>
              {data.modes.map((row) => (
                <tr key={row.mode}>
                  <td>{row.mode.toUpperCase()}</td>
                  <td>{row.attempts}</td>
                  <td>{row.validated_successes}</td>
                  <td>{row.mean_latency_ms}</td>
                  <td>{row.median_latency_ms}</td>
                  <td>{row.p95_latency_ms}</td>
                  <td>{row.mean_pcap_bytes}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="panel">
        <div className="eyebrow">STATISTICAL ANALYSIS</div>
        <h3>Friedman Test</h3>
        <div className="ml-detail">
          <span>Statistic</span>
          <strong>{data.statistical_analysis.friedman_statistic}</strong>
        </div>
        <div className="ml-detail">
          <span>p-value</span>
          <strong>{data.statistical_analysis.friedman_p_value}</strong>
        </div>
        <p className="muted-copy">
          {data.statistical_analysis.conclusion}
        </p>
      </div>
    </Module>
  );
}

function EvidencePage({ data }) {
  const [query, setQuery] = useState("");
  const [search, setSearch] = useState("");
  const [offset, setOffset] = useState(0);
  const [limit] = useState(10);
  const [entries, setEntries] = useState([]);
  const [total, setTotal] = useState(0);
  const [listLoading, setListLoading] = useState(true);
  const [listError, setListError] = useState("");
  const [selected, setSelected] = useState(null);
  const [inspectLoading, setInspectLoading] = useState(false);
  const [inspectError, setInspectError] = useState("");

  const healthy =
    data.verified === data.inventory_entries &&
    data.missing === 0 &&
    data.mismatches === 0 &&
    data.unsafe_paths_skipped === 0;

  useEffect(() => {
    let active = true;

    async function loadEntries() {
      setListLoading(true);
      setListError("");

      try {
        const result = await getEvidenceEntries(query, offset, limit);
        if (!active) return;

        setEntries(result.entries || []);
        setTotal(result.total || 0);
      } catch (error) {
        if (active) setListError(error.message);
      } finally {
        if (active) setListLoading(false);
      }
    }

    loadEntries();
    return () => {
      active = false;
    };
  }, [query, offset, limit]);

  async function handleInspect(path) {
    setSelected(null);
    setInspectError("");
    setInspectLoading(true);

    try {
      const result = await inspectEvidence(path);
      setSelected(result);
    } catch (error) {
      setInspectError(error.message);
    } finally {
      setInspectLoading(false);
    }
  }

  function handleSearch(event) {
    event.preventDefault();
    setOffset(0);
    setQuery(search.trim());
    setSelected(null);
  }

  const currentStart = total === 0 ? 0 : offset + 1;
  const currentEnd = Math.min(offset + limit, total);
  const canGoBack = offset > 0;
  const canGoForward = offset + limit < total;

  return (
    <Module title="Evidence Explorer"
      subtitle="Search evidence records and inspect individual SHA-256 integrity results.">

      <section className="metric-grid">
        <Metric icon={Database} label="Inventory Entries"
          value={data.inventory_entries} sub="Recorded inventory" color="blue" />
        <Metric icon={CheckCircle2} label="Verified"
          value={data.verified} sub="SHA-256 matches" color="green" />
        <Metric icon={AlertTriangle} label="Mismatches"
          value={data.mismatches} sub="Hash differences" color="purple" />
        <Metric icon={FolderSearch} label="Missing"
          value={data.missing} sub="Unavailable files" color="cyan" />
      </section>

      <div className="panel">
        <div className="panel-heading">
          <div>
            <div className="eyebrow">INTEGRITY VERIFICATION</div>
            <h3>Evidence Integrity Status</h3>
          </div>
          <span className={`result ${healthy ? "pass" : "detected"}`}>
            {healthy ? "ALL VERIFIED" : "REVIEW REQUIRED"}
          </span>
        </div>

        <p className="muted-copy">
          Algorithm: {data.algorithm}. Verification is recomputed by the backend
          against the current inventory entries.
        </p>

        <div className="ml-divider" />
        <div className="ml-detail">
          <span>Missing files</span><strong>{data.missing}</strong>
        </div>
        <div className="ml-detail">
          <span>Hash mismatches</span><strong>{data.mismatches}</strong>
        </div>
        <div className="ml-detail">
          <span>Unsafe paths skipped</span><strong>{data.unsafe_paths_skipped}</strong>
        </div>
      </div>

      <div className="panel evidence-browser">
        <div className="panel-heading">
          <div>
            <div className="eyebrow">EVIDENCE MANAGEMENT</div>
            <h3>Evidence File Explorer</h3>
            <p className="muted-copy">
              Search the integrity inventory and select a file to inspect it.
            </p>
          </div>
          <span className="result pass">{total} RECORDS</span>
        </div>

        <form className="evidence-search" onSubmit={handleSearch}>
          <div className="evidence-search-input">
            <Search size={18} />
            <input
              type="text"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder="Search phase, filename, or evidence path..."
            />
          </div>
          <button type="submit" className="evidence-action">
            Search
          </button>
          <button
            type="button"
            className="evidence-secondary"
            onClick={() => {
              setSearch("");
              setQuery("");
              setOffset(0);
              setSelected(null);
            }}
          >
            Clear
          </button>
        </form>

        {listError && <p className="evidence-error">{listError}</p>}

        <div className="evidence-table-wrap">
          <table className="evidence-table">
            <thead>
              <tr>
                <th>Evidence path</th>
                <th>Size</th>
                <th>SHA-256</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {listLoading ? (
                <tr>
                  <td colSpan="4">Loading evidence records...</td>
                </tr>
              ) : entries.length === 0 ? (
                <tr>
                  <td colSpan="4">No matching evidence records found.</td>
                </tr>
              ) : entries.map((entry) => (
                <tr key={entry.path}>
                  <td className="evidence-path">{entry.path}</td>
                  <td>{Number(entry.size_bytes).toLocaleString()} B</td>
                  <td className="evidence-hash">
                    {entry.sha256.slice(0, 16)}...
                  </td>
                  <td>
                    <button
                      type="button"
                      className="evidence-inspect"
                      onClick={() => handleInspect(entry.path)}
                    >
                      Inspect
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="evidence-pagination">
          <span>
            Showing {currentStart}–{currentEnd} of {total}
          </span>
          <div>
            <button
              type="button"
              className="evidence-secondary"
              disabled={!canGoBack || listLoading}
              onClick={() => setOffset(Math.max(0, offset - limit))}
            >
              Previous
            </button>
            <button
              type="button"
              className="evidence-action"
              disabled={!canGoForward || listLoading}
              onClick={() => setOffset(offset + limit)}
            >
              Next
            </button>
          </div>
        </div>
      </div>

      {(inspectLoading || inspectError || selected) && (
        <div className="panel evidence-inspection">
          <div className="panel-heading">
            <div>
              <div className="eyebrow">FILE-LEVEL VERIFICATION</div>
              <h3>Evidence Inspection</h3>
            </div>
            {selected && (
              <span className={`result ${selected.verified ? "pass" : "detected"}`}>
                {selected.status}
              </span>
            )}
          </div>

          {inspectLoading && <p className="muted-copy">Inspecting file and calculating SHA-256...</p>}
          {inspectError && <p className="evidence-error">{inspectError}</p>}

          {selected && (
            <>
              <div className="evidence-inspect-path">{selected.path}</div>
              <div className="evidence-detail-grid">
                <div>
                  <span>Status</span>
                  <strong>{selected.status}</strong>
                </div>
                <div>
                  <span>Algorithm</span>
                  <strong>{selected.algorithm}</strong>
                </div>
                <div>
                  <span>Expected size</span>
                  <strong>{selected.expected_size_bytes?.toLocaleString()} B</strong>
                </div>
                <div>
                  <span>Actual size</span>
                  <strong>{selected.actual_size_bytes?.toLocaleString()} B</strong>
                </div>
                <div>
                  <span>Hash match</span>
                  <strong>{selected.hash_matches ? "YES" : "NO"}</strong>
                </div>
                <div>
                  <span>Size match</span>
                  <strong>{selected.size_matches ? "YES" : "NO"}</strong>
                </div>
              </div>

              <div className="evidence-hash-block">
                <span>Expected SHA-256</span>
                <code>{selected.expected_sha256 || "Unavailable"}</code>
                <span>Actual SHA-256</span>
                <code>{selected.actual_sha256 || "Unavailable"}</code>
              </div>
            </>
          )}
        </div>
      )}
    </Module>
  );
}
function ReportsPage({ data }) {
  const [selected, setSelected] = useState(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewError, setPreviewError] = useState("");

  async function openPreview(report) {
    setSelected(null);
    setPreviewError("");
    setPreviewLoading(true);

    try {
      const result = await previewReport(report.path);
      setSelected(result);
    } catch (err) {
      setPreviewError(err.message);
    } finally {
      setPreviewLoading(false);
    }
  }

  async function handleDownload(report) {
    try {
      await downloadReport(report.path);
    } catch (err) {
      setPreviewError(err.message);
    }
  }

  return (
    <Module title="Reports"
      subtitle="Preview and download original project reports.">

      <div className="panel table-panel">
        <div className="panel-heading">
          <div>
            <div className="eyebrow">PROJECT REPORT LIBRARY</div>
            <h3>Available Reports</h3>
          </div>
          <span className="panel-tag">{data.count} FILES</span>
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>FILE</th>
                <th>TYPE</th>
                <th>SIZE</th>
                <th>ACTIONS</th>
              </tr>
            </thead>
            <tbody>
              {data.reports.map((report) => (
                <tr key={report.path}>
                  <td>{report.name}</td>
                  <td>{report.type.toUpperCase()}</td>
                  <td>{(report.size_bytes / 1024).toFixed(1)} KB</td>
                  <td>
                    <div className="report-actions">
                      <button
                        className="report-button"
                        onClick={() => openPreview(report)}
                      >
                        <Search size={13} /> Preview
                      </button>
                      <button
                        className="report-button download"
                        onClick={() => handleDownload(report)}
                      >
                        <ArrowUpRight size={13} /> Download
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {previewLoading && (
        <div className="panel">
          <LoaderCircle className="spin" size={20} />
          Loading report preview...
        </div>
      )}

      {previewError && (
        <div className="error-banner">
          <CircleX size={18} />
          {previewError}
        </div>
      )}

      {selected && (
        <div className="panel report-preview">
          <div className="panel-heading">
            <div>
              <div className="eyebrow">REPORT PREVIEW</div>
              <h3>{selected.name}</h3>
              <p>{selected.path} · {selected.size_bytes} bytes</p>
            </div>
            <button
              className="report-button"
              onClick={() => setSelected(null)}
            >
              Close
            </button>
          </div>

          <pre>{selected.content}</pre>
        </div>
      )}
    </Module>
  );
}


function SystemHealthPage({ data }) {
  const [health, setHealth] = useState(data);
  const [refreshing, setRefreshing] = useState(false);
  const [refreshError, setRefreshError] = useState("");

  useEffect(() => {
    setHealth(data);
  }, [data]);

  async function refreshHealth() {
    setRefreshing(true);
    setRefreshError("");

    try {
      const latest = await getHealth();
      setHealth(latest);
    } catch (err) {
      setRefreshError(err.message || "Health refresh failed.");
    } finally {
      setRefreshing(false);
    }
  }

  const checks = health?.checks || {};
  const models = health?.ml_models || {};
  const runtime = health?.runtime || {};

  const phases = [
    { key: "phase9", label: "Phase 9", description: "Protocol security metrics" },
    { key: "phase11", label: "Phase 11", description: "ML research evidence" },
    { key: "phase12", label: "Phase 12", description: "Assurance and revalidation" },
    { key: "phase13", label: "Phase 13", description: "Performance and integrity" },
  ];

  const availableCount = phases.filter(
    (phase) => checks[phase.key]?.available
  ).length;

  const systemHealthy = health?.status === "healthy";

  return (
    <Module
      title="System Health"
      subtitle="Operational status and historical evidence availability"
    >
      <div className="health-overview panel">
        <div className="health-main-status">
          <div className={`health-status-icon ${systemHealthy ? "success" : "warning"}`}>
            {systemHealthy ? <CheckCircle2 size={30} /> : <AlertTriangle size={30} />}
          </div>
          <div>
            <div className="eyebrow">OVERALL SYSTEM STATUS</div>
            <h2>{health?.status?.toUpperCase() || "UNKNOWN"}</h2>
            <p>{health?.mode || "Waiting for health data"}</p>
          </div>
        </div>

        <button
          className="health-refresh"
          onClick={refreshHealth}
          disabled={refreshing}
        >
          <RefreshCw size={15} className={refreshing ? "spin" : ""} />
          {refreshing ? "Checking..." : "Refresh Health"}
        </button>
      </div>

      {refreshError && (
        <div className="notice health-error">
          <AlertTriangle size={16} />
          {refreshError}
        </div>
      )}

      <div className="metric-grid health-metrics">
        <div className="metric-card">
          <div className="metric-icon green"><CheckCircle2 size={18} /></div>
          <div className="metric-label">Evidence phases available</div>
          <div className="metric-value">{availableCount}/4</div>
          <div className="metric-sub">Phase 9 to Phase 13 checks</div>
        </div>

        <div className="metric-card">
          <div className="metric-icon blue"><BrainCircuit size={18} /></div>
          <div className="metric-label">Recorded model loads</div>
          <div className="metric-value">{models.loaded ?? 0}/{models.total ?? 0}</div>
          <div className="metric-sub">{models.status || "Unavailable"}</div>
        </div>

        <div className="metric-card">
          <div className="metric-icon purple"><Database size={18} /></div>
          <div className="metric-label">Phase 12 records</div>
          <div className="metric-value">{checks.phase12?.records ?? 0}</div>
          <div className="metric-sub">Latest assurance session</div>
        </div>

        <div className="metric-card">
          <div className="metric-icon cyan"><Activity size={18} /></div>
          <div className="metric-label">ML runtime inference</div>
          <div className="metric-value">Offline</div>
          <div className="metric-sub">Live inference not connected</div>
        </div>
      </div>

      <section className="panel health-panel">
        <div className="panel-heading">
          <div>
            <div className="eyebrow">PHASE VALIDATION</div>
            <h3>Evidence Availability</h3>
            <p>Availability of the required historical project evidence</p>
          </div>
          <span className="panel-tag">4 PHASES</span>
        </div>

        <div className="health-phase-list">
          {phases.map((phase) => {
            const check = checks[phase.key] || {};
            const available = check.available === true;

            return (
              <div className="health-phase-row" key={phase.key}>
                <div className={`health-phase-icon ${available ? "success" : "warning"}`}>
                  {available ? <CheckCircle2 size={19} /> : <AlertTriangle size={19} />}
                </div>

                <div className="health-phase-info">
                  <strong>{phase.label}</strong>
                  <small>{phase.description}</small>

                  {phase.key === "phase12" && check.session && (
                    <small>
                      Session: {check.session} · {check.records} records
                    </small>
                  )}

                  {(check.files || (check.path ? [check.path] : [])).map((file) => (
                    <small className="health-file" key={file}>{file}</small>
                  ))}
                </div>

                <span className={`health-badge ${available ? "success" : "warning"}`}>
                  {available ? "AVAILABLE" : "UNAVAILABLE"}
                </span>
              </div>
            );
          })}
        </div>
      </section>

      <div className="content-grid health-detail-grid">
        <section className="panel">
          <div className="panel-heading">
            <div>
              <div className="eyebrow">PHASE 11</div>
              <h3>ML Model Diagnostics</h3>
              <p>Recorded artifact-loading results</p>
            </div>
            <span className={`health-badge ${models.status === "SUCCESS" ? "success" : "warning"}`}>
              {models.status || "UNKNOWN"}
            </span>
          </div>

          <div className="health-model-count">
            {models.loaded ?? 0}
            <span> / {models.total ?? 0} models recorded as loaded</span>
          </div>

          <div className="progress-track success">
            <div
              style={{
                width: `${models.total ? (models.loaded / models.total) * 100 : 0}%`
              }}
            />
          </div>

          <div className="health-primary-model">
            <small>PRIMARY MODEL</small>
            <strong>{models.primary_model || "Unavailable"}</strong>
          </div>
        </section>

        <section className="panel">
          <div className="panel-heading">
            <div>
              <div className="eyebrow">RUNTIME CAPABILITIES</div>
              <h3>Integration Status</h3>
              <p>Current runtime limitations and policy controls</p>
            </div>
          </div>

          <div className="health-runtime-list">
            {Object.entries(runtime).map(([key, value]) => (
              <div className="health-runtime-row" key={key}>
                <span>{key.replaceAll("_", " ")}</span>
                <strong>{String(value)}</strong>
              </div>
            ))}
          </div>
        </section>
      </div>

      <div className="notice health-disclaimer">
        <AlertTriangle size={17} />
        Model-loading values are recorded diagnostics, not live reload tests.
        ML feature extraction and live inference are not integrated.
        The deterministic policy engine remains authoritative.
      </div>
    </Module>
  );
}

function Module({ title, subtitle, children }) {
  return (
    <>
      <section className="welcome-row">
        <div>
          <div className="eyebrow">SECURITY ASSURANCE / MODULE</div>
          <h2>{title}</h2>
          <p>{subtitle}</p>
        </div>
        <div className="historical-tag">
          <Database size={15} /> API DATA
        </div>
      </section>
      {children}
    </>
  );
}

export default App;

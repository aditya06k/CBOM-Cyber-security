import { Component } from "react";

export default class ErrorBoundary extends Component {
  state = { error: null };
  static getDerivedStateFromError(error) { return { error }; }
  componentDidCatch(error, info) { console.error("UI error", error, info); }
  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div className="mx-auto max-w-xl px-4 py-24">
        <div className="rounded-xl border border-red-200 bg-white p-6 shadow-sm">
          <p className="text-sm font-semibold text-slate-900">Something went wrong while displaying the results.</p>
          <p className="mt-2 text-sm text-slate-600">{String(this.state.error?.message || this.state.error)}</p>
          <button onClick={() => { this.setState({ error: null }); this.props.onReset?.(); }}
            className="mt-4 rounded-lg bg-brand px-4 py-2 text-sm font-semibold text-white hover:bg-brand-dark">
            Start a new scan
          </button>
        </div>
      </div>
    );
  }
}

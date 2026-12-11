import React from 'react';
import ReactDOM from 'react-dom/client';
import { BrowserRouter } from 'react-router';
import App from '@/App';
import { ErrorBoundary } from '@/components/ErrorBoundary';
import '@/index.css';

const rootEl = document.getElementById('root');
if (!rootEl) throw new Error('[sphyr-console] Root element #root not found.');
ReactDOM.createRoot(rootEl).render(
  <React.StrictMode>
    <ErrorBoundary>
      <BrowserRouter basename="/">
        <App />
      </BrowserRouter>
    </ErrorBoundary>
  </React.StrictMode>,
);

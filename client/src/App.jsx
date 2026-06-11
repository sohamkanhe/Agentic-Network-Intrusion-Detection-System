import React from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import Layout from './components/Layout';
import Overview from './pages/Overview';
import L4Threats from './pages/L4Threats';
import L7Proxy from './pages/L7Proxy';
import Deception from './pages/Deception';
import AgentConsole from './pages/AgentConsole';
import { NIDSProvider } from './context/NIDSContext';

function App() {
  return (
    <NIDSProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/" element={<Layout />}>
            <Route index element={<Overview />} />
            <Route path="l4" element={<L4Threats />} />
            <Route path="l7" element={<L7Proxy />} />
            <Route path="deception" element={<Deception />} />
            <Route path="agent" element={<AgentConsole />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Route>
        </Routes>
      </BrowserRouter>
    </NIDSProvider>
  );
}

export default App;

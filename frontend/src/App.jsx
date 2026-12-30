import { BrowserRouter as Router, Routes, Route, Navigate } from "react-router-dom";
import { Navbar } from "./components/Navbar";
import { Footer } from "./components/Footer";
import { Home } from "./pages/Home";
import { ModelInsights } from "./pages/ModelInsights";

export default function App() {
  return (
    <Router>
      <div className="min-h-screen bg-[#F5F5F5] flex flex-col font-sans selection:bg-[#195742] selection:text-white antialiased">
        <Navbar />
        <main className="flex-1 max-w-6xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-6 sm:py-8">
          <Routes>
            <Route path="/" element={<Home />} />
            <Route path="/model-insights" element={<ModelInsights />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </main>
        <Footer />
      </div>
    </Router>
  );
}

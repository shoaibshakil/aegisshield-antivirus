import React from 'react';
import { FileCode2, Download, Play, ShieldAlert, CheckCircle, Info } from 'lucide-react';
import { TEST_VECTORS, createTestFile, type TestVector } from '../engine/eicarTestGenerator.ts';

interface EicarTestLabProps {
  onScanTestVector: (file: File) => void;
  onScanAllVectors: (files: File[]) => void;
}

export const EicarTestLabView: React.FC<EicarTestLabProps> = ({
  onScanTestVector,
  onScanAllVectors,
}) => {
  const handleDownload = (vector: TestVector) => {
    const file = createTestFile(vector);
    const url = URL.createObjectURL(file);
    const a = document.createElement('a');
    a.href = url;
    a.download = vector.fileName;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleScanDirect = (vector: TestVector) => {
    const file = createTestFile(vector);
    onScanTestVector(file);
  };

  const handleScanAll = () => {
    const files = TEST_VECTORS.map((v) => createTestFile(v));
    onScanAllVectors(files);
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-2">
            <h2 className="text-lg font-bold text-slate-100">EICAR & Threat Verification Lab</h2>
            <span className="text-xs font-mono text-blue-400 font-semibold">[Harmless Test Vectors]</span>
          </div>
          <p className="text-xs text-slate-400 mt-1 max-w-2xl">
            Verify that AegisShield detection is 100% active and authentic. These industry-standard test files contain zero malicious shellcode, but simulate real malware signatures to prove engine functionality safely.
          </p>
        </div>

        <button
          onClick={handleScanAll}
          className="flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 rounded-md transition-colors shadow-sm self-start sm:self-auto shrink-0"
        >
          <Play className="w-3.5 h-3.5" />
          <span>Scan All Test Vectors</span>
        </button>
      </div>

      {/* Info Notice */}
      <div className="p-3.5 bg-blue-950/20 border border-blue-900/40 rounded-lg text-blue-200/90 text-xs flex items-start gap-2.5">
        <Info className="w-4 h-4 text-blue-400 shrink-0 mt-0.5" />
        <div>
          <strong className="text-blue-100">Why EICAR Matters:</strong> The EICAR standard file was developed by European security researchers so users and system administrators can test antivirus software without placing computers at risk. Real antivirus engines detect this test sequence and alert immediately.
        </div>
      </div>

      {/* Test Vectors Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {TEST_VECTORS.map((vec) => (
          <div
            key={vec.id}
            className="p-4 bg-slate-950/50 border border-slate-800/80 rounded-xl flex flex-col justify-between space-y-3"
          >
            <div>
              <div className="flex items-center justify-between">
                <span className="text-xs font-mono text-slate-400 font-medium">{vec.category}</span>
                <span className="text-[11px] font-mono text-red-400 font-bold">{vec.fileName}</span>
              </div>
              <h3 className="text-sm font-bold text-slate-100 mt-1">{vec.name}</h3>
              <p className="text-xs text-slate-400 mt-1.5">{vec.description}</p>
            </div>

            <div className="pt-2 border-t border-slate-800/60">
              <div className="text-[11px] font-mono text-slate-400 mb-2">
                Expected Detection: <span className="text-amber-400 font-semibold">{vec.expectedThreat}</span>
              </div>

              <div className="flex items-center gap-2">
                <button
                  onClick={() => handleScanDirect(vec)}
                  className="flex-1 flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-slate-800 hover:bg-slate-700 rounded-md transition-colors"
                >
                  <Play className="w-3 h-3 text-blue-400" />
                  <span>Scan in AegisShield</span>
                </button>
                <button
                  onClick={() => handleDownload(vec)}
                  className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-300 hover:text-white hover:bg-slate-800 border border-slate-800 rounded-md transition-colors"
                  title="Download harmless file to test on Windows"
                >
                  <Download className="w-3 h-3 text-slate-400" />
                  <span>Download</span>
                </button>
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};

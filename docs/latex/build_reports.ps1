# Build script for OGK Vietnamese LaTeX Reports (pdfLaTeX — Overleaf & MiKTeX compatible)
# Usage: .\docs\latex\build_reports.ps1
$ErrorActionPreference = "Stop"
$latexDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$docsDir = Split-Path -Parent $latexDir

Push-Location $latexDir
try {
    foreach ($doc in @("BaoCao_OGK_DeHieu", "BaoCaoChinh", "BaoCaoKyThuatMang")) {
        Write-Host "=== Compiling $doc.tex (Pass 1/2) ===" -ForegroundColor Cyan
        & pdflatex -interaction=nonstopmode -halt-on-error "$doc.tex" | Select-Object -Last 20
        if ($LASTEXITCODE -ne 0) { throw "pdfLaTeX Pass 1 failed for $doc.tex" }

        Write-Host "=== Compiling $doc.tex (Pass 2/2) ===" -ForegroundColor Cyan
        & pdflatex -interaction=nonstopmode -halt-on-error "$doc.tex" | Select-Object -Last 20
        if ($LASTEXITCODE -ne 0) { throw "pdfLaTeX Pass 2 failed for $doc.tex" }

        Copy-Item "$doc.pdf" (Join-Path $docsDir "$doc.pdf") -Force
        Write-Host "Copied -> $docsDir\$doc.pdf" -ForegroundColor Green
    }
} finally {
    Pop-Location
}

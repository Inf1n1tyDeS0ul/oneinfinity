// lucide-react dropped all brand/company logo icons (including Github) in its
// v1 major release -- see https://lucide.dev/guide/advanced/custom-icons for
// the recommended migration path (inline the brand SVG). This mirrors the
// exact markup lucide-react's own removed <Github /> icon used to render, so
// existing className-driven sizing/coloring (`w-4 h-4 text-slate-400`) keeps
// working unchanged via `fill="currentColor"`.
export default function GithubIcon({ className }) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 24 24"
      fill="currentColor"
      className={className}
      aria-hidden="true"
    >
      <path d="M12 .297c-6.63 0-12 5.373-12 12 0 5.303 3.438 9.8 8.205 11.385.6.113.82-.258.82-.577 0-.285-.01-1.04-.015-2.04-3.338.724-4.042-1.61-4.042-1.61-.546-1.385-1.333-1.754-1.333-1.754-1.089-.745.084-.729.084-.729 1.205.084 1.84 1.237 1.84 1.237 1.07 1.834 2.807 1.304 3.492.997.108-.775.418-1.305.76-1.605-2.665-.303-5.467-1.333-5.467-5.93 0-1.31.467-2.382 1.236-3.222-.124-.303-.536-1.524.117-3.176 0 0 1.008-.323 3.3 1.23A11.48 11.48 0 0112 5.803c1.02.004 2.047.138 3.006.404 2.291-1.553 3.297-1.23 3.297-1.23.655 1.652.243 2.873.12 3.176.77.84 1.235 1.912 1.235 3.222 0 4.61-2.805 5.624-5.478 5.922.43.37.823 1.1.823 2.222 0 1.605-.015 2.898-.015 3.293 0 .322.218.696.826.578C20.566 22.092 24 17.592 24 12.297c0-6.627-5.373-12-12-12" />
    </svg>
  );
}

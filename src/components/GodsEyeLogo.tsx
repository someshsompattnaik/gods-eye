export function GodsEyeLogo({ className = "h-7 w-7" }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 64 64"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      {/* Outer Hexagonal Cyber Shield Aperture */}
      <path
        d="M32 4L55 17.25V46.75L32 60L9 46.75V17.25L32 4Z"
        stroke="#38BDF8"
        strokeWidth="2.75"
        strokeLinejoin="round"
      />
      {/* Top & Bottom Tactical Chevrons */}
      <path
        d="M22 14.5L32 9L42 14.5"
        stroke="#0EA5E9"
        strokeWidth="2.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path
        d="M22 49.5L32 55L42 49.5"
        stroke="#0EA5E9"
        strokeWidth="2.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      {/* Cybernetic All-Seeing Eye Contour */}
      <path
        d="M12.5 32C17.8 22.8 24.5 19.2 32 19.2C39.5 19.2 46.2 22.8 51.5 32C46.2 41.2 39.5 44.8 32 44.8C24.5 44.8 17.8 41.2 12.5 32Z"
        stroke="#38BDF8"
        strokeWidth="2.75"
        strokeLinejoin="round"
      />
      {/* HUD Targeting Arcs */}
      <circle
        cx="32"
        cy="32"
        r="10.2"
        stroke="#7DD3FC"
        strokeWidth="1.5"
        strokeDasharray="11 5"
      />
      {/* Iris & Core */}
      <circle cx="32" cy="32" r="5.8" stroke="#38BDF8" strokeWidth="2.6" />
      <circle cx="32" cy="32" r="2.2" fill="#E0F2FE" />
    </svg>
  );
}

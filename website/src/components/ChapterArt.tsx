import React from 'react';

// The chapter title and question supply the accessible name of each link.
export default function ChapterArt({ scene }: { scene: 'wallet' | 'grant' | 'trust' }) {
  return (
    <svg
      className={'chapter-art ' + scene}
      viewBox="0 0 320 140"
      aria-hidden="true"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinejoin="round"
      strokeLinecap="round"
    >
      <path opacity=".4" d="M0 49H48L70 70H250L272 49H320M0 91H48L70 70M250 70L272 91H320" />
      <path opacity=".7" strokeDasharray="2 6" d="M0 70H320" />
      {scene === 'wallet' && (
        <>
          <circle cx="72" cy="70" r="3" fill="currentColor" />
          <circle cx="248" cy="70" r="3" fill="currentColor" />
        </>
      )}
      {scene === 'grant' && (
        <>
          {[32, 16, 0].map((y) => (
            <g transform={'translate(0 ' + y + ')'} key={y}>
              <path d="M95 53v7l65 32 65-32v-7" fill="var(--elevated)" />
              <path d="M95 53l65-32 65 32-65 32Z" fill="var(--panel)" />
              <path d="M109 64l9 4" strokeWidth="3" />
            </g>
          ))}
          <circle cx="148" cy="50" r="8" strokeWidth="4" />
          <path d="M155 54l19 9m-7-3 4-4m3 7 4-4" strokeWidth="4" />
        </>
      )}
      {scene === 'trust' && (
        <>
          <circle cx="160" cy="70" r="52" strokeDasharray="2 6" opacity=".7" />
          <path
            d="M160 26q12 10 34 13v27q0 28-34 46-34-18-34-46V39q22-3 34-13Z"
            fill="var(--panel)"
            strokeWidth="2"
          />
          <path d="M145 67l10 10 21-23" strokeWidth="4" />
          <circle cx="87" cy="70" r="4" fill="currentColor" />
          <circle cx="233" cy="70" r="4" fill="currentColor" />
        </>
      )}
    </svg>
  );
}

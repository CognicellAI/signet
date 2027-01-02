import React, { useEffect, useRef } from 'react';
import useBaseUrl from '@docusaurus/useBaseUrl';

export default function WalletFigure({ scene, title }: { scene: string; title: string }) {
  const frame = useRef<HTMLIFrameElement>(null);
  useEffect(() => {
    const element = frame.current!;
    let observer: ResizeObserver;
    function measure() {
      observer?.disconnect();
      const content = element.contentDocument?.body;
      if (!content) return;
      observer = new ResizeObserver(() => {
        element.style.height = Math.ceil(content.getBoundingClientRect().height) + 'px';
      });
      observer.observe(content);
    }
    element.addEventListener('load', measure);
    measure();
    return () => {
      observer?.disconnect();
      element.removeEventListener('load', measure);
    };
  }, [scene]);
  return (
    <iframe
      ref={frame}
      title={title}
      src={useBaseUrl('/wallet-stories/') + '#scene=' + scene}
      style={{
        display: 'block',
        width: '100%',
        height: 510,
        border: 0,
        borderRadius: 14,
        margin: '1.5rem 0',
      }}
    />
  );
}

import React, { useEffect, useRef, useState } from 'react';
import defaults from '@theme-original/MDXComponents';

function Table(props: React.ComponentProps<'table'>) {
  const ref = useRef<HTMLTableElement>(null);
  const [scrolls, setScrolls] = useState(false);
  useEffect(() => {
    const table = ref.current!;
    const observer = new ResizeObserver(() => {
      setScrolls(table.scrollWidth > table.clientWidth);
    });
    observer.observe(table);
    return () => observer.disconnect();
  }, []);
  return <table {...props} ref={ref} tabIndex={scrolls ? 0 : undefined} />;
}

export default { ...defaults, table: Table };

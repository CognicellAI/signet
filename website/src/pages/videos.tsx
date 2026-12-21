import React from 'react';
import Layout from '@theme/Layout';
import useBaseUrl from '@docusaurus/useBaseUrl';

const videos = [
  {
    id: 'overview',
    title: 'Signet in one minute',
    audience: 'For decision makers',
    description:
      'A support agent refunds eighteen dollars on its own — then the same call is refused at five thousand, and one switch cuts the agent off. Grant bounds, one approval pause, deterministic denials, and the kill switch, all from a recorded wallet trace.',
    src: '/videos/signet-explainer-overview.mp4',
    poster: '/videos/signet-explainer-overview-poster.jpg',
    duration: '64 s',
  },
  {
    id: 'developers',
    title: 'Anatomy of a bounded call',
    audience: 'For agent developers',
    description:
      'One A2A 1.0 invocation followed at the protocol layer: did:webvh identities, RFC 9421 content-bound proofs over exact bytes, grant math and fail-closed Rego, reserve-before-dispatch metering, projected responses, idempotent retries, the deterministic 403, and the 5-Ws audit trail — every fragment verbatim from a recorded wallet trace.',
    src: '/videos/signet-explainer-developers.mp4',
    poster: '/videos/signet-explainer-developers-poster.jpg',
    duration: '104 s',
  },
];

export default function Videos() {
  const base = useBaseUrl('/');
  const withBase = (path: string) => base + path.replace(/^\//, '');
  return (
    <Layout title="Videos" description="Explainer videos: Signet for decision makers and for agent developers">
      <main className="container margin-vert--lg">
        <header style={{maxWidth: 860, margin: '0 auto 2.5rem'}}>
          <p style={{fontFamily: 'var(--ifm-font-family-monospace)', letterSpacing: '0.08em', color: 'var(--ifm-color-emphasis-600)', marginBottom: '0.5rem'}}>SIGNET / VIDEOS</p>
          <h1>Watch a wallet govern a call.</h1>
          <p>
            Both films follow the same recorded exchange between an external agent and an
            owner-controlled wallet — one told for decision makers, one at the protocol layer
            for agent developers. No live wallet is contacted; every number on screen comes
            from a recorded trace.
          </p>
        </header>
        {videos.map((video) => (
          <section key={video.id} style={{maxWidth: 980, margin: '0 auto 3rem'}}>
            <h2>{video.title}</h2>
            <p style={{marginBottom: '0.75rem'}}>
              <strong>{video.audience}</strong> · {video.duration}
            </p>
            <p style={{maxWidth: 860}}>{video.description}</p>
            <video
              controls
              preload="metadata"
              poster={withBase(video.poster)}
              src={withBase(video.src)}
              style={{width: '100%', borderRadius: 8, border: '1px solid var(--ifm-color-emphasis-300)', background: '#000'}}
            >
              Your browser does not support the video tag.{' '}
              <a href={withBase(video.src)}>Download the video</a>.
            </video>
          </section>
        ))}
        <section style={{maxWidth: 980, margin: '0 auto'}}>
          <h2>Try it yourself</h2>
          <p>
            Follow the <a href={useBaseUrl('/wallet-owners/quickstart/')}>quickstart</a> to watch a
            real wallet enforce bounds locally, or explore the recorded{' '}
            <a href="https://signetlock.dev/playground/">playground</a> walkthroughs behind these films.
            Agent developers: the Python SDK quickstart covers{' '}
            <code>signet-client</code>, the ADK adapter, and A2A 1.0 interop.
          </p>
        </section>
      </main>
    </Layout>
  );
}

const fs = require('node:fs/promises');
const path = require('node:path');

// Use Docusaurus permalinks so a moved page doesn't leave an old search result.
module.exports = ({ siteDir }) => ({
  name: 'signet-search',
  async allContentLoaded({ allContent, actions }) {
    const { docs } = allContent['docusaurus-plugin-content-docs'].default.loadedVersions[0];
    const pages = await Promise.all(
      docs
        .filter((doc) => !doc.unlisted)
        .map(async (doc) => {
          const source = await fs.readFile(
            path.resolve(siteDir, doc.source.replace(/^@site\//, '')),
            'utf8',
          );
          const text = source
            .replace(/^---[^]*?\n---\n/, '')
            .replace(/\]\([^)]+\)/g, ']')
            .replace(/<[^>\n]+>/g, '')
            .replace(/\s+/g, ' ')
            .toLowerCase();
          return { title: doc.title, url: doc.permalink, text };
        }),
    );
    await actions.createData('manual.json', JSON.stringify(pages));
  },
});

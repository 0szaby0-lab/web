// A képeket/zenéket/videót telepítéskor tölti le az eredeti nyilvános
// tárolóból, ha hiányoznak (pl. új tárolóból történő telepítésnél).
const fs = require('fs');
const path = require('path');
const https = require('https');

const BASE = 'https://raw.githubusercontent.com/Sz4by/weboldalam/main/';
const FILES = [
  'public/szaby/images/cover1.jpg',
  'public/szaby/images/cover2.jpg',
  'public/szaby/images/discord-white.png',
  'public/szaby/images/instagram-white.png',
  'public/szaby/images/rounded_profile.png',
  'public/szaby/images/spotify-white.png',
  'public/szaby/images/steam-white.png',
  'public/szaby/images/tiktok-white.png',
  'public/szaby/images/youtube-white.png',
  'public/szaby/music/1.mp3',
  'public/szaby/music/2.mp3',
  'public/szaby/music/holdin-on.mp3',
  'public/szaby/videos/background.mp4',
];

function download(url, dest, redirects = 0) {
  return new Promise((resolve, reject) => {
    https.get(url, (res) => {
      if ([301, 302, 307, 308].includes(res.statusCode) && res.headers.location && redirects < 5) {
        res.resume();
        return resolve(download(res.headers.location, dest, redirects + 1));
      }
      if (res.statusCode !== 200) {
        res.resume();
        return reject(new Error(`${url} -> HTTP ${res.statusCode}`));
      }
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      const out = fs.createWriteStream(dest);
      res.pipe(out);
      out.on('finish', () => out.close(resolve));
      out.on('error', reject);
    }).on('error', reject);
  });
}

(async () => {
  for (const file of FILES) {
    const dest = path.join(__dirname, '..', file);
    if (fs.existsSync(dest) && fs.statSync(dest).size > 0) continue;
    console.log('Média letöltése:', file);
    try {
      await download(BASE + file, dest);
    } catch (err) {
      console.warn('Nem sikerült letölteni:', file, err.message);
    }
  }
})();

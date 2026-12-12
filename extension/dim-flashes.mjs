const randomBetween = (min, max) => min + Math.random() * (max - min);

export function startDimFlashes(layer, count) {
  const preference = matchMedia('(prefers-reduced-motion: reduce)');
  const particles = Array.from({ length: count }, () => {
    const particle = document.createElement('span');
    particle.className = 'dim-flash';
    return particle;
  });
  const active = new Map();
  layer.append(...particles);

  function drift(particle, beginMidway = false) {
    const width = layer.clientWidth;
    const height = layer.clientHeight;
    const radius = particle.offsetWidth / 2;
    const goesRight = Math.random() < 0.5;
    const inset = randomBetween(0.04, 0.25) * width;
    const start = goesRight ? inset : width - inset;
    const edge = goesRight ? width + radius : -radius;
    const finishAt = Math.random() < 0.2 ? edge : start + (edge - start) * randomBetween(0.26, 0.82);
    const fadeFrom = randomBetween(0.42, 0.77);
    const point = x => `translate3d(${x}px, ${randomBetween(0.12, 0.88) * height}px, 0) translate(-50%, -50%)`;
    const speed = randomBetween(0.11, 0.36) * (width || 1);
    const duration = Math.max(2200, Math.min(9000, Math.abs(finishAt - start) / speed * 1000));
    const intensity = randomBetween(0.62, 0.8);
    const animation = particle.animate([
      { transform: point(start), opacity: 0 },
      { opacity: intensity, offset: 0.18 },
      { opacity: intensity * 0.85, offset: fadeFrom },
      { transform: point(finishAt), opacity: 0 }
    ], { duration });
    if (beginMidway) animation.currentTime = randomBetween(0.15, 0.65) * duration;
    active.set(particle, animation);
    animation.onfinish = () => drift(particle);
  }

  function stop() {
    for (const animation of active.values()) {
      animation.onfinish = null;
      animation.cancel();
    }
    active.clear();
  }

  function updatePreference() {
    stop();
    if (!preference.matches) particles.forEach(particle => drift(particle, true));
  }

  preference.addEventListener('change', updatePreference);
  updatePreference();
  return () => {
    preference.removeEventListener('change', updatePreference);
    stop();
    particles.forEach(particle => particle.remove());
  };
}

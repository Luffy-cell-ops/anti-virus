(() => {
  const carousel = document.getElementById('carousel');
  if (!carousel) return;
  const slides = carousel.querySelector('.slides');
  const slideCount = slides.children.length;
  let idx = 0;
  const update = () => { slides.style.transform = `translateX(${-idx*100}%)`; };
  carousel.querySelector('.prev').addEventListener('click', () => { idx = (idx - 1 + slideCount) % slideCount; update(); });
  carousel.querySelector('.next').addEventListener('click', () => { idx = (idx + 1) % slideCount; update(); });
  setInterval(() => { idx = (idx + 1) % slideCount; update(); }, 4000);
})();


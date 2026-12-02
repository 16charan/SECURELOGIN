document.addEventListener("DOMContentLoaded", function() {
    const slides = document.querySelectorAll(".carousel-slide");
    const dots = document.querySelectorAll("#carousel-dots button");
    const prevBtn = document.getElementById("carousel-prev");
    const nextBtn = document.getElementById("carousel-next");
    const carouselContainer = document.getElementById("hero-carousel");

    if (!slides.length) return;

    let currentIndex = 0;
    let autoPlayTimer = null;
    const intervalMs = 4500;

    function goToSlide(index) {
        slides.forEach((slide, idx) => {
            if (idx === index) {
                slide.classList.remove("opacity-0", "translate-x-12", "pointer-events-none");
                slide.classList.add("opacity-100", "translate-x-0");
            } else {
                slide.classList.remove("opacity-100", "translate-x-0");
                slide.classList.add("opacity-0", "translate-x-12", "pointer-events-none");
            }
        });

        dots.forEach((dot, idx) => {
            if (idx === index) {
                dot.className = "w-3 h-3 rounded-full bg-cyan-400 transition-all duration-300 dot-active scale-110";
            } else {
                dot.className = "w-3 h-3 rounded-full bg-slate-700 hover:bg-slate-600 transition-all duration-300";
            }
        });

        currentIndex = index;
    }

    function nextSlide() {
        let next = (currentIndex + 1) % slides.length;
        goToSlide(next);
    }

    function prevSlide() {
        let prev = (currentIndex - 1 + slides.length) % slides.length;
        goToSlide(prev);
    }

    function startAutoPlay() {
        stopAutoPlay();
        autoPlayTimer = setInterval(nextSlide, intervalMs);
    }

    function stopAutoPlay() {
        if (autoPlayTimer) {
            clearInterval(autoPlayTimer);
            autoPlayTimer = null;
        }
    }

    if (nextBtn) nextBtn.addEventListener("click", () => { nextSlide(); startAutoPlay(); });
    if (prevBtn) prevBtn.addEventListener("click", () => { prevSlide(); startAutoPlay(); });

    dots.forEach((dot, idx) => {
        dot.addEventListener("click", () => {
            goToSlide(idx);
            startAutoPlay();
        });
    });

    if (carouselContainer) {
        carouselContainer.addEventListener("mouseenter", stopAutoPlay);
        carouselContainer.addEventListener("mouseleave", startAutoPlay);
    }

    startAutoPlay();
});

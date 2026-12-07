
// Update the dashboard clock
function updateClock() {
    const clock = document.getElementById("current-time");

    if (clock) {
        clock.textContent = new Date().toLocaleString(undefined, {
            dateStyle: "medium",
            timeStyle: "medium"
        });
    }
}

updateClock();
setInterval(updateClock, 1000);


// Highlight the active navigation section
const navLinks = document.querySelectorAll(".nav-link");

navLinks.forEach(link => {
    link.addEventListener("click", () => {
        navLinks.forEach(item => item.classList.remove("active"));
        link.classList.add("active");
    });
});

document.querySelectorAll(".clickable-row").forEach(row => {
    const navigate = () => window.location.assign(row.dataset.href);
    row.addEventListener("click", navigate);
    row.addEventListener("keydown", event => {
        if (event.key === "Enter" || event.key === " ") {
            event.preventDefault();
            navigate();
        }
    });
});

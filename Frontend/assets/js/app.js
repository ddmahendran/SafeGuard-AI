
// SafeGuard web - Shared application functionality

async function loadCurrentUser() {
    try {
        const response = await fetch("/api/profile", {
            method: "GET",
            credentials: "same-origin",
            headers: {
                "Accept": "application/json"
            }
        });

        if (response.status === 401) {
            window.location.href = "index.html";
            return;
        }

        if (!response.ok) {
            throw new Error("Unable to retrieve account information.");
        }

        const user = await response.json();

        const username = user.username || "User";
        const firstName = username.trim().split(/\s+/)[0] || "User";
        const initial = firstName.charAt(0).toUpperCase();

        // Update sidebar usernames
        document.querySelectorAll(".user-name, #sideName").forEach(element => {
            element.textContent = username;
        });

        // Update dashboard greeting
        const welcomeName = document.getElementById("welcomeName");
        if (welcomeName) {
            welcomeName.textContent = firstName;
        }

        // Update avatar initials
        document.querySelectorAll("#sideAvatar, #topAvatar").forEach(element => {
            element.textContent = initial;
        });

    } catch (error) {
        console.error("Account information error:", error);
    }
}


// Logout using the existing Flask API
document.querySelectorAll(".logout-btn, #logoutBtn").forEach(button => {
    button.addEventListener("click", async () => {

        button.disabled = true;

        try {
            const response = await fetch("/api/logout", {
                method: "POST",
                credentials: "same-origin"
            });

            if (response.ok) {
                window.location.href = "index.html";
            } else {
                button.disabled = false;
                alert("Logout failed. Please try again.");
            }

        } catch (error) {
            button.disabled = false;
            console.error("Logout error:", error);
            alert("Unable to contact the server. Please try again.");
        }
    });
});


// Mobile sidebar menu
const menuButton = document.getElementById("menuBtn");

menuButton?.addEventListener("click", () => {
    document.getElementById("sidebar")?.classList.toggle("sidebar-open");
});


// Load logged-in user information
loadCurrentUser();
 
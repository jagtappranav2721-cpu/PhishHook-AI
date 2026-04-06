document.getElementById('scan-btn').addEventListener('click', async () => {
    const resultDiv = document.getElementById('result');
    resultDiv.innerText = "Analyzing...";
    resultDiv.style.color = "white";

    // Get current tab URL
    let [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    
    if (tab && tab.url) {
        try {
            const response = await fetch('http://localhost:5000/predict', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({ url: tab.url })
            });
            const data = await response.json();
            
            if (data.is_phishing) {
                resultDiv.innerText = data.status + "\n" + data.confidence + "% certainty";
                resultDiv.style.color = "#ef4444";
            } else {
                resultDiv.innerText = data.status + "\n" + data.confidence + "% certainty";
                resultDiv.style.color = "#10b981";
            }
        } catch (error) {
            resultDiv.innerText = "Error tracking URL. Is the Flask app running?";
        }
    } else {
        resultDiv.innerText = "Cannot fetch URL for this tab.";
    }
});

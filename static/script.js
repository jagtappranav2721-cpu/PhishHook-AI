document.getElementById('detection-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    
    const urlInput = document.getElementById('url-input').value;
    const loader = document.getElementById('loader');
    const resultSection = document.getElementById('result-section');
    const importanceSection = document.getElementById('importance-section');
    const statusText = document.getElementById('status-text');
    const confidenceScore = document.getElementById('confidence-score');
    const confidenceBar = document.getElementById('confidence-bar');
    const featureList = document.getElementById('feature-list');
    
    // UI Reset
    resultSection.classList.add('hidden');
    importanceSection.classList.add('hidden');
    loader.classList.remove('hidden');
    featureList.innerHTML = '';
    confidenceBar.style.width = '0%';
    
    try {
        const response = await fetch('/predict', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ url: urlInput })
        });
        
        const data = await response.json();
        
        if (!response.ok) {
            throw new Error(data.error || 'Server error occurred');
        }
        
        // Hide loader, show results
        loader.classList.add('hidden');
        resultSection.classList.remove('hidden');
        importanceSection.classList.remove('hidden');
        
        // Populate Data
        statusText.innerText = data.status;
        confidenceScore.innerText = `${data.confidence}%`;
        
        // Animations and Colors
        setTimeout(() => {
            confidenceBar.style.width = `${data.confidence}%`;
        }, 100);
        
        if (data.is_phishing) {
            statusText.style.color = 'var(--danger)';
            confidenceBar.style.backgroundColor = 'var(--danger)';
        } else {
            statusText.style.color = 'var(--success)';
            confidenceBar.style.backgroundColor = 'var(--success)';
        }

        // Add subset of features for context
        const featureNames = [
            "Having IP Address", "URL Length", "Shortening Service", "Has @ Symbol", 
            "// Redirecting", "Prefix Suffix (-)", "Having Subdomain", "SSL State"
        ];
        
        // Render max 8 features just as a UI showcase
        for (let i = 0; i < 8; i++) {
            let li = document.createElement('li');
            let val = data.features[i]; // 1 means safe, -1 phishing, 0 suspicious
            
            let icon = '✅';
            let color = 'var(--success)';
            if (val === -1) { icon = '⚠️'; color = 'var(--danger)'; }
            else if (val === 0) { icon = '❓'; color = '#fbbf24'; }
            
            li.style.borderLeftColor = color;
            li.innerHTML = `<span>${icon}</span> &nbsp; ${featureNames[i]}`;
            featureList.appendChild(li);
        }
        
    } catch (err) {
        loader.classList.add('hidden');
        alert("Error analyzing URL: " + err.message);
    }
});

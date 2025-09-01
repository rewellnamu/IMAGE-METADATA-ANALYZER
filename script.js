
        const dropZone = document.querySelector('.drop-zone');
        const fileInput = document.getElementById('fileInput');
        const loading = document.getElementById('loading');
        const content = document.getElementById('content');
        const securityAlerts = document.getElementById('securityAlerts');
        const alertsList = document.getElementById('alertsList');
        const previewImage = document.getElementById('previewImage');
        const hashData = document.getElementById('hashData');
        const fileMetadata = document.getElementById('fileMetadata');
        const imageMetadata = document.getElementById('imageMetadata');
        const exifMetadata = document.getElementById('exifMetadata');
        const gpsMetadata = document.getElementById('gpsMetadata');
        const forensicMetadata = document.getElementById('forensicMetadata');
        const binaryAnalysis = document.getElementById('binaryAnalysis');
        const hexViewer = document.getElementById('hexViewer');
        const exifPanel = document.getElementById('exifPanel');
        const gpsPanel = document.getElementById('gpsPanel');

        let currentFileArrayBuffer = null;
        let currentFileName = '';
        let securityIssues = [];

        // Drag and drop functionality
        dropZone.addEventListener('dragover', (e) => {
            e.preventDefault();
            dropZone.classList.add('dragover');
        });

        dropZone.addEventListener('dragleave', () => {
            dropZone.classList.remove('dragover');
        });

        dropZone.addEventListener('drop', (e) => {
            e.preventDefault();
            dropZone.classList.remove('dragover');
            const files = e.dataTransfer.files;
            if (files.length > 0) {
                handleFile(files[0]);
            }
        });

        fileInput.addEventListener('change', (e) => {
            if (e.target.files.length > 0) {
                handleFile(e.target.files[0]);
            }
        });

        function handleFile(file) {
            if (!file.type.startsWith('image/')) {
                alert('Please select a valid image file.');
                return;
            }

            showLoading();
            currentFileName = file.name;
            securityIssues = [];
            
            // Read file as ArrayBuffer for comprehensive analysis
            const reader = new FileReader();
            reader.onload = (e) => {
                currentFileArrayBuffer = e.target.result;
                
                // Also read as data URL for preview
                const reader2 = new FileReader();
                reader2.onload = (e2) => {
                    previewImage.src = e2.target.result;
                    performComprehensiveAnalysis(file, currentFileArrayBuffer, e2.target.result);
                };
                reader2.readAsDataURL(file);
            };
            reader.readAsArrayBuffer(file);
        }

        function performComprehensiveAnalysis(file, arrayBuffer, dataUrl) {
            // Clear previous data
            clearAllData();

            // Generate file hashes
            generateFileHashes(arrayBuffer);
            
            // Analyze file properties
            analyzeFileProperties(file, arrayBuffer);
            
            // Analyze binary structure
            analyzeBinaryStructure(arrayBuffer);
            
            // Load image for dimension analysis
            const img = new Image();
            img.onload = () => {
                analyzeImageProperties(img);
                extractEXIFData(img);
                performForensicAnalysis(file, arrayBuffer);
                generateHexView(arrayBuffer);
                showSecurityAlerts();
                hideLoading();
            };
            img.src = dataUrl;
        }

        function clearAllData() {
            hashData.innerHTML = '';
            fileMetadata.innerHTML = '';
            imageMetadata.innerHTML = '';
            exifMetadata.innerHTML = '';
            gpsMetadata.innerHTML = '';
            forensicMetadata.innerHTML = '';
            binaryAnalysis.innerHTML = '';
            hexViewer.innerHTML = '';
            alertsList.innerHTML = '';
            exifPanel.classList.add('hidden');
            gpsPanel.classList.add('hidden');
            securityAlerts.classList.add('hidden');
        }

        function generateFileHashes(arrayBuffer) {
            const uint8Array = new Uint8Array(arrayBuffer);
            const wordArray = CryptoJS.lib.WordArray.create(uint8Array);
            
            const hashes = {
                'MD5': CryptoJS.MD5(wordArray).toString(),
                'SHA1': CryptoJS.SHA1(wordArray).toString(),
                'SHA256': CryptoJS.SHA256(wordArray).toString()
            };

            Object.entries(hashes).forEach(([algorithm, hash]) => {
                const hashItem = document.createElement('div');
                hashItem.className = 'hash-item';
                hashItem.innerHTML = `
                    <span class="hash-label">${algorithm}:</span>
                    <span class="hash-value" onclick="copyToClipboard('${hash}')" title="Click to copy">
                        ${hash.substring(0, 16)}...
                    </span>
                `;
                hashData.appendChild(hashItem);
            });
        }

        function analyzeFileProperties(file, arrayBuffer) {
            const uint8Array = new Uint8Array(arrayBuffer);
            const entropy = calculateEntropy(uint8Array);
            const compressionRatio = calculateCompressionRatio(arrayBuffer);
            
            const fileInfo = {
                'File Name': file.name,
                'File Size': `${formatFileSize(file.size)} (${file.size.toLocaleString()} bytes)`,
                'MIME Type': file.type,
                'Last Modified': new Date(file.lastModified).toLocaleString(),
                'File Extension': getFileExtension(file.name),
                'Entropy': `${entropy.toFixed(4)} bits (${entropy > 7.5 ? 'High - Possible encryption/compression' : 'Normal'})`,
                'Compression Ratio': `${compressionRatio.toFixed(2)}:1`,
                'Creation Timestamp': new Date().toISOString()
            };

            displayMetadata(fileMetadata, fileInfo);

            // Security checks
            if (entropy > 7.5) {
                addSecurityIssue('high', 'High entropy detected - file may contain encrypted or heavily compressed data');
            }
            if (file.name.includes('..') || file.name.includes('/') || file.name.includes('\\')) {
                addSecurityIssue('high', 'Suspicious file path characters detected');
            }
        }

        function analyzeBinaryStructure(arrayBuffer) {
            const uint8Array = new Uint8Array(arrayBuffer);
            const fileSignature = Array.from(uint8Array.slice(0, 16))
                .map(b => b.toString(16).padStart(2, '0'))
                .join(' ').toUpperCase();
            
            const nullBytes = countNullBytes(uint8Array);
            const suspiciousPatterns = findSuspiciousPatterns(uint8Array);
            
            const binaryInfo = {
                'File Signature': fileSignature,
                'Header Type': identifyFileType(uint8Array),
                'Null Bytes': `${nullBytes} (${((nullBytes / uint8Array.length) * 100).toFixed(2)}%)`,
                'Suspicious Patterns': suspiciousPatterns.length,
                'Embedded Files': detectEmbeddedFiles(uint8Array),
                'Polyglot Risk': assessPolyglotRisk(uint8Array)
            };

            displayMetadata(binaryAnalysis, binaryInfo);

            if (suspiciousPatterns.length > 0) {
                addSecurityIssue('medium', `${suspiciousPatterns.length} suspicious binary patterns detected`);
            }
        }

        function analyzeImageProperties(img) {
            const canvas = document.createElement('canvas');
            const ctx = canvas.getContext('2d');
            canvas.width = img.width;
            canvas.height = img.height;
            ctx.drawImage(img, 0, 0);
            
            const imageData = ctx.getImageData(0, 0, img.width, img.height);
            const colorAnalysis = analyzeColors(imageData.data);
            
            const imageInfo = {
                'Width': `${img.width} pixels`,
                'Height': `${img.height} pixels`,
                'Aspect Ratio': calculateAspectRatio(img.width, img.height),
                'Resolution': `${img.width} × ${img.height}`,
                'Megapixels': ((img.width * img.height) / 1000000).toFixed(2) + ' MP',
                'Color Depth': '24-bit (assumed)',
                'Unique Colors': colorAnalysis.uniqueColors.toLocaleString(),
                'Dominant Color': colorAnalysis.dominantColor,
                'LSB Potential': assessLSBSteganography(imageData.data),
                'Pixel Density': calculatePixelDensity(img.width, img.height)
            };

            displayMetadata(imageMetadata, imageInfo);
        }

        function extractEXIFData(img) {
            EXIF.getData(img, () => {
                const exifData = EXIF.getAllTags(img);
                if (Object.keys(exifData).length === 0) return;

                exifPanel.classList.remove('hidden');
                
                const sensitiveExif = {};
                const locationData = {};
                let hasGPS = false;

                // Process all EXIF data
                Object.entries(exifData).forEach(([key, value]) => {
                    if (value !== null && value !== undefined && value !== '') {
                        let formattedValue = formatEXIFValue(key, value);
                        
                        // Check for GPS data
                        if (key.startsWith('GPS')) {
                            locationData[key] = formattedValue;
                            hasGPS = true;
                            addSecurityIssue('high', 'GPS location data found in EXIF - privacy risk');
                        }
                        // Check for sensitive metadata
                        else if (['Make', 'Model', 'Software', 'Artist', 'Copyright', 'UserComment', 'ImageDescription'].includes(key)) {
                            sensitiveExif[key] = formattedValue;
                            if (key === 'Software' && value.toLowerCase().includes('photoshop')) {
                                addSecurityIssue('medium', 'Image editing software detected - possible manipulation');
                            }
                        }
                        // Technical data
                        else {
                            sensitiveExif[key] = formattedValue;
                        }
                    }
                });

                displayMetadata(exifMetadata, sensitiveExif);

                if (hasGPS) {
                    gpsPanel.classList.remove('hidden');
                    displayMetadata(gpsMetadata, locationData);
                }

                addSecurityIssue('medium', 'EXIF metadata present - potential privacy leak');
            });
        }

        function performForensicAnalysis(file, arrayBuffer) {
            const uint8Array = new Uint8Array(arrayBuffer);
            
            const forensicInfo = {
                'File Authenticity': assessFileAuthenticity(uint8Array),
                'Modification Signs': detectModificationSigns(uint8Array),
                'Steganography Risk': assessSteganographyRisk(uint8Array),
                'Metadata Integrity': assessMetadataIntegrity(uint8Array),
                'Chain of Custody': 'Unknown - Original analysis',
                'Digital Signature': checkDigitalSignature(uint8Array),
                'Embedded Thumbnails': countEmbeddedThumbnails(uint8Array),
                'JPEG Comments': extractJPEGComments(uint8Array),
                'Color Profile': extractColorProfile(uint8Array),
                'Creation Software': detectCreationSoftware(uint8Array)
            };

            displayMetadata(forensicMetadata, forensicInfo);
        }

        function generateHexView(arrayBuffer) {
            const uint8Array = new Uint8Array(arrayBuffer);
            const maxBytes = Math.min(512, uint8Array.length); // Show first 512 bytes
            
            let hexString = '';
            let asciiString = '';
            
            for (let i = 0; i < maxBytes; i += 16) {
                // Offset
                const offset = i.toString(16).padStart(8, '0').toUpperCase();
                hexString += `${offset}  `;
                
                // Hex bytes
                for (let j = 0; j < 16; j++) {
                    if (i + j < maxBytes) {
                        const byte = uint8Array[i + j];
                        hexString += byte.toString(16).padStart(2, '0').toUpperCase() + ' ';
                        asciiString += (byte >= 32 && byte <= 126) ? String.fromCharCode(byte) : '.';
                    } else {
                        hexString += '   ';
                        asciiString += ' ';
                    }
                    
                    if (j === 7) hexString += ' '; // Extra space in middle
                }
                
                hexString += ` |${asciiString}|\n`;
                asciiString = '';
            }
            
            if (maxBytes < uint8Array.length) {
                hexString += `\n... (${uint8Array.length - maxBytes} more bytes)`;
            }
            
            hexViewer.textContent = hexString;
        }

        function showSecurityAlerts() {
            if (securityIssues.length === 0) return;
            
            securityAlerts.classList.remove('hidden');
            
            securityIssues.forEach(issue => {
                const alertItem = document.createElement('div');
                alertItem.className = 'alert-item';
                
                const icon = issue.level === 'high' ? '🚨' : issue.level === 'medium' ? '⚠️' : 'ℹ️';
                
                alertItem.innerHTML = `
                    <span class="alert-icon">${icon}</span>
                    <span class="alert-text">${issue.message}</span>
                `;
                
                alertsList.appendChild(alertItem);
            });
        }

        // Utility Functions
        function addSecurityIssue(level, message) {
            securityIssues.push({ level, message });
        }

        function displayMetadata(container, data) {
            Object.entries(data).forEach(([key, value]) => {
                const item = document.createElement('div');
                item.className = 'metadata-item';
                
                // Add special styling for security-relevant items
                if (key.toLowerCase().includes('gps') || key.toLowerCase().includes('location')) {
                    item.classList.add('danger-item');
                } else if (key.toLowerCase().includes('software') || key.toLowerCase().includes('artist') || key.toLowerCase().includes('copyright')) {
                    item.classList.add('warning-item');
                }
                
                item.innerHTML = `
                    <span class="metadata-label">${key}:</span>
                    <span class="metadata-value">${value}</span>
                `;
                container.appendChild(item);
            });
        }

        function calculateEntropy(data) {
            const freq = new Array(256).fill(0);
            data.forEach(byte => freq[byte]++);
            
            let entropy = 0;
            const len = data.length;
            
            freq.forEach(count => {
                if (count > 0) {
                    const p = count / len;
                    entropy -= p * Math.log2(p);
                }
            });
            
            return entropy;
        }

        function calculateCompressionRatio(arrayBuffer) {
            // Estimate compression by comparing with theoretical minimum
            const originalSize = arrayBuffer.byteLength;
            const estimatedCompressed = originalSize * 0.7; // Rough estimate
            return originalSize / estimatedCompressed;
        }

        function countNullBytes(data) {
            return data.filter(byte => byte === 0).length;
        }

        function findSuspiciousPatterns(data) {
            const patterns = [];
            
            // Look for executable signatures
            const executableSignatures = [
                [0x4D, 0x5A], // MZ (PE)
                [0x7F, 0x45, 0x4C, 0x46], // ELF
                [0xCA, 0xFE, 0xBA, 0xBE], // Mach-O
                [0x50, 0x4B, 0x03, 0x04], // ZIP/JAR
                [0x52, 0x61, 0x72, 0x21] // RAR
            ];
            
            executableSignatures.forEach(sig => {
                for (let i = 0; i <= data.length - sig.length; i++) {
                    let match = true;
                    for (let j = 0; j < sig.length; j++) {
                        if (data[i + j] !== sig[j]) {
                            match = false;
                            break;
                        }
                    }
                    if (match) {
                        patterns.push(`Executable signature at offset ${i}`);
                    }
                }
            });
            
            return patterns;
        }

        function detectEmbeddedFiles(data) {
            let count = 0;
            const signatures = [
                [0xFF, 0xD8, 0xFF], // JPEG
                [0x89, 0x50, 0x4E, 0x47], // PNG
                [0x47, 0x49, 0x46], // GIF
                [0x25, 0x50, 0x44, 0x46] // PDF
            ];
            
            signatures.forEach(sig => {
                for (let i = 1; i <= data.length - sig.length; i++) {
                    let match = true;
                    for (let j = 0; j < sig.length; j++) {
                        if (data[i + j] !== sig[j]) {
                            match = false;
                            break;
                        }
                    }
                    if (match) count++;
                }
            });
            
            return count > 1 ? `${count - 1} potential embedded files` : 'None detected';
        }

        function assessPolyglotRisk(data) {
            // Check for multiple file format signatures
            const jpegSig = data[0] === 0xFF && data[1] === 0xD8;
            const pngSig = data[0] === 0x89 && data[1] === 0x50 && data[2] === 0x4E && data[3] === 0x47;
            const gifSig = data[0] === 0x47 && data[1] === 0x49 && data[2] === 0x46;
            
            // Look for secondary signatures in the file
            let secondaryFormats = 0;
            const signatures = [[0xFF, 0xD8], [0x89, 0x50], [0x47, 0x49], [0x50, 0x4B]];
            
            signatures.forEach(sig => {
                for (let i = 100; i < Math.min(1000, data.length - sig.length); i++) {
                    if (data[i] === sig[0] && data[i + 1] === sig[1]) {
                        secondaryFormats++;
                        break;
                    }
                }
            });
            
            return secondaryFormats > 0 ? 'High - Multiple format signatures detected' : 'Low';
        }

        function identifyFileType(data) {
            const signatures = {
                'JPEG': [0xFF, 0xD8, 0xFF],
                'PNG': [0x89, 0x50, 0x4E, 0x47],
                'GIF87a': [0x47, 0x49, 0x46, 0x38, 0x37, 0x61],
                'GIF89a': [0x47, 0x49, 0x46, 0x38, 0x39, 0x61],
                'BMP': [0x42, 0x4D],
                'TIFF (LE)': [0x49, 0x49, 0x2A, 0x00],
                'TIFF (BE)': [0x4D, 0x4D, 0x00, 0x2A],
                'WebP': [0x52, 0x49, 0x46, 0x46]
            };
            
            for (const [type, sig] of Object.entries(signatures)) {
                let match = true;
                for (let i = 0; i < sig.length && i < data.length; i++) {
                    if (data[i] !== sig[i]) {
                        match = false;
                        break;
                    }
                }
                if (match) return type;
            }
            
            return 'Unknown/Custom';
        }

        function analyzeColors(pixelData) {
            const colorMap = new Map();
            let dominantColor = { r: 0, g: 0, b: 0, count: 0 };
            
            for (let i = 0; i < pixelData.length; i += 4) {
                const r = pixelData[i];
                const g = pixelData[i + 1];
                const b = pixelData[i + 2];
                const color = `${r},${g},${b}`;
                
                const count = (colorMap.get(color) || 0) + 1;
                colorMap.set(color, count);
                
                if (count > dominantColor.count) {
                    dominantColor = { r, g, b, count };
                }
            }
            
            return {
                uniqueColors: colorMap.size,
                dominantColor: `rgb(${dominantColor.r}, ${dominantColor.g}, ${dominantColor.b})`
            };
        }

        function assessLSBSteganography(pixelData) {
            let suspiciousPatterns = 0;
            let lsbChanges = 0;
            
            // Check LSB patterns in red channel
            for (let i = 0; i < Math.min(10000, pixelData.length); i += 4) {
                const lsb = pixelData[i] & 1;
                if (i > 0) {
                    const prevLsb = pixelData[i - 4] & 1;
                    if (lsb !== prevLsb) lsbChanges++;
                }
            }
            
            const changeRate = lsbChanges / (Math.min(10000, pixelData.length) / 4);
            
            if (changeRate > 0.4 && changeRate < 0.6) {
                return 'Medium - Unusual LSB patterns detected';
            } else if (changeRate < 0.1 || changeRate > 0.9) {
                return 'High - Highly regular LSB patterns (suspicious)';
            }
            
            return 'Low - Normal variation';
        }

        function calculatePixelDensity(width, height) {
            const totalPixels = width * height;
            if (totalPixels < 100000) return 'Low (< 0.1MP)';
            if (totalPixels < 1000000) return 'Medium (< 1MP)';
            if (totalPixels < 10000000) return 'High (< 10MP)';
            return 'Very High (> 10MP)';
        }

        function formatEXIFValue(key, value) {
            if (key === 'ExposureTime') {
                return value < 1 ? `1/${Math.round(1/value)}s` : `${value}s`;
            } else if (key === 'FNumber') {
                return `f/${value}`;
            } else if (key === 'FocalLength') {
                return `${value}mm`;
            } else if (key === 'Flash') {
                return value === 0 ? 'No Flash' : 'Flash Fired';
            } else if (key.startsWith('GPS') && typeof value === 'object') {
                return Array.isArray(value) ? value.join(', ') : JSON.stringify(value);
            }
            return String(value);
        }

        function assessFileAuthenticity(data) {
            // Check for common manipulation indicators
            let score = 100;
            
            // Check for multiple JPEG restart markers (possible splice)
            let restartMarkers = 0;
            for (let i = 0; i < data.length - 1; i++) {
                if (data[i] === 0xFF && data[i + 1] >= 0xD0 && data[i + 1] <= 0xD7) {
                    restartMarkers++;
                }
            }
            
            if (restartMarkers > 10) score -= 20;
            
            // Check for inconsistent EXIF data
            const entropy = calculateEntropy(data);
            if (entropy < 6.5) score -= 15; // Too low entropy
            if (entropy > 7.8) score -= 10; // Too high entropy
            
            return `${score}% confidence (${score > 80 ? 'Likely authentic' : score > 60 ? 'Possibly modified' : 'Likely manipulated'})`;
        }

        function detectModificationSigns(data) {
            const signs = [];
            
            // Check for thumbnail/image size mismatches
            if (data[0] === 0xFF && data[1] === 0xD8) { // JPEG
                // Look for APP1 segments (EXIF data)
                let hasEXIF = false;
                let hasThumbnail = false;
                
                for (let i = 2; i < Math.min(1000, data.length - 4); i++) {
                    if (data[i] === 0xFF && data[i + 1] === 0xE1) {
                        hasEXIF = true;
                        // Check for thumbnail marker
                        for (let j = i; j < Math.min(i + 200, data.length - 2); j++) {
                            if (data[j] === 0xFF && data[j + 1] === 0xD8) {
                                hasThumbnail = true;
                                break;
                            }
                        }
                        break;
                    }
                }
                
                if (hasEXIF && !hasThumbnail) signs.push('Missing thumbnail in EXIF');
                if (!hasEXIF) signs.push('No EXIF data (possible stripping)');
            }
            
            return signs.length > 0 ? signs.join(', ') : 'No obvious signs detected';
        }

        function assessSteganographyRisk(data) {
            let risk = 0;
            const reasons = [];
            
            // Check file size anomalies
            const expectedSize = estimateExpectedSize(data);
            const actualSize = data.length;
            const sizeRatio = actualSize / expectedSize;
            
            if (sizeRatio > 1.5) {
                risk += 30;
                reasons.push('Unusually large file size');
            }
            
            // Check entropy in different sections
            const sectionSize = Math.floor(data.length / 4);
            let entropyVariation = 0;
            
            for (let i = 0; i < 4; i++) {
                const section = data.slice(i * sectionSize, (i + 1) * sectionSize);
                const entropy = calculateEntropy(section);
                entropyVariation += Math.abs(entropy - 7.0);
            }
            
            if (entropyVariation < 2.0) {
                risk += 25;
                reasons.push('Uniform entropy distribution');
            }
            
            const riskLevel = risk > 50 ? 'High' : risk > 25 ? 'Medium' : 'Low';
            const reasonText = reasons.length > 0 ? ` (${reasons.join(', ')})` : '';
            
            return `${riskLevel}${reasonText}`;
        }

        function assessMetadataIntegrity(data) {
            // Check for metadata consistency
            if (data[0] === 0xFF && data[1] === 0xD8) { // JPEG
                let metadataBlocks = 0;
                let corruptedBlocks = 0;
                
                for (let i = 2; i < Math.min(2000, data.length - 4); i++) {
                    if (data[i] === 0xFF && (data[i + 1] >= 0xE0 && data[i + 1] <= 0xEF)) {
                        metadataBlocks++;
                        
                        // Check block length
                        const blockLength = (data[i + 2] << 8) | data[i + 3];
                        if (blockLength < 2 || i + blockLength > data.length) {
                            corruptedBlocks++;
                        }
                    }
                }
                
                const integrity = corruptedBlocks === 0 ? 100 : Math.max(0, 100 - (corruptedBlocks / metadataBlocks * 100));
                return `${integrity.toFixed(1)}% intact (${metadataBlocks} blocks, ${corruptedBlocks} corrupted)`;
            }
            
            return 'Cannot assess - Unsupported format';
        }

        function checkDigitalSignature(data) {
            // Look for digital signature markers
            const signatureMarkers = [
                [0x30, 0x82], // ASN.1 DER
                [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7], // OID prefix
            ];
            
            for (const marker of signatureMarkers) {
                for (let i = 0; i <= data.length - marker.length; i++) {
                    let match = true;
                    for (let j = 0; j < marker.length; j++) {
                        if (data[i + j] !== marker[j]) {
                            match = false;
                            break;
                        }
                    }
                    if (match) return 'Potential signature found';
                }
            }
            
            return 'None detected';
        }

        function countEmbeddedThumbnails(data) {
            let count = 0;
            
            // Look for JPEG thumbnails in EXIF
            for (let i = 0; i < data.length - 2; i++) {
                if (data[i] === 0xFF && data[i + 1] === 0xD8 && i > 100) { // Skip main image header
                    count++;
                }
            }
            
            return count > 1 ? `${count - 1} thumbnails` : 'None';
        }

        function extractJPEGComments(data) {
            const comments = [];
            
            for (let i = 0; i < data.length - 4; i++) {
                if (data[i] === 0xFF && data[i + 1] === 0xFE) { // COM segment
                    const length = (data[i + 2] << 8) | data[i + 3];
                    if (length > 2 && i + 4 + length - 2 <= data.length) {
                        const comment = new TextDecoder('utf-8').decode(data.slice(i + 4, i + 4 + length - 2));
                        comments.push(comment);
                    }
                }
            }
            
            return comments.length > 0 ? comments.join('; ') : 'None found';
        }

        function extractColorProfile(data) {
            // Look for ICC profile
            for (let i = 0; i < data.length - 4; i++) {
                if (data[i] === 0xFF && data[i + 1] === 0xE2) { // APP2 segment (ICC)
                    return 'ICC profile present';
                }
            }
            
            // Check for other color space indicators
            if (data.includes(0x73, 0x52, 0x47, 0x42)) { // sRGB
                return 'sRGB color space';
            }
            
            return 'Standard/Unknown';
        }

        function detectCreationSoftware(data) {
            const softwareSignatures = {
                'Adobe Photoshop': [0x41, 0x64, 0x6F, 0x62, 0x65], // "Adobe"
                'GIMP': [0x47, 0x49, 0x4D, 0x50], // "GIMP"
                'Paint.NET': [0x50, 0x61, 0x69, 0x6E, 0x74], // "Paint"
                'Canva': [0x43, 0x61, 0x6E, 0x76, 0x61], // "Canva"
            };
            
            for (const [software, signature] of Object.entries(softwareSignatures)) {
                for (let i = 0; i <= data.length - signature.length; i++) {
                    let match = true;
                    for (let j = 0; j < signature.length; j++) {
                        if (data[i + j] !== signature[j]) {
                            match = false;
                            break;
                        }
                    }
                    if (match) return software;
                }
            }
            
            return 'Unknown/Camera native';
        }

        function estimateExpectedSize(data) {
            // Rough estimation based on file type
            if (data[0] === 0xFF && data[1] === 0xD8) { // JPEG
                return data.length * 0.8; // JPEG typically 80% of raw
            } else if (data[0] === 0x89 && data[1] === 0x50) { // PNG
                return data.length * 0.6; // PNG more compressed
            }
            
            return data.length;
        }

        function formatFileSize(bytes) {
            if (bytes === 0) return '0 Bytes';
            const k = 1024;
            const sizes = ['Bytes', 'KB', 'MB', 'GB'];
            const i = Math.floor(Math.log(bytes) / Math.log(k));
            return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
        }

        function calculateAspectRatio(width, height) {
            const gcd = (a, b) => b === 0 ? a : gcd(b, a % b);
            const divisor = gcd(width, height);
            return `${width / divisor}:${height / divisor}`;
        }

        function getFileExtension(filename) {
            return filename.split('.').pop().toLowerCase();
        }

        function copyToClipboard(text) {
            navigator.clipboard.writeText(text).then(() => {
                // Visual feedback could be added here
                console.log('Copied to clipboard');
            });
        }

        function copyHexData() {
            copyToClipboard(hexViewer.textContent);
        }

        function showLoading() {
            loading.classList.remove('hidden');
            content.classList.add('hidden');
            securityAlerts.classList.add('hidden');
        }

        function hideLoading() {
            loading.classList.add('hidden');
            content.classList.remove('hidden');
        }
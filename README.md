# Unsure Reader

A vision assistant can read a photo of a receipt, form, or label and give a confident answer even when the picture is too blurry, washed out by glare, cut off at the edges, or read differently by two passes. A person, or their local vision or coding bot, runs this tool on a saved reading from an image, text recognition, or vision agent, and it answers TRUSTED, VERIFY_FIELD, or UNSURE / REFUSE_TO_GUESS, with the confidence of each field and plain instructions for retaking the photo.

## Give This to Your AI Coding Bot

~~~text
Copy the visionpsy-unsure-reader folder, then from inside it run:
  node --version                      (must be 20 or newer)
  npm test                            (runs the offline test suite)
  node bin/visionpsy-unsure-reader.mjs fixtures/crisp_document.json
  node bin/visionpsy-unsure-reader.mjs fixtures/blurry_glare_cropped_receipt.json --json
Save the image quality numbers and the fields your vision model read into one JSON file
shaped like {"image": {"width": 1600, "height": 2200, "blur_laplacian_variance": 420, "glare_ratio": 0.01, "contrast": 0.7, "edges_visible": {"top": true, "right": true, "bottom": true, "left": true}}, "fields": [{"name": "total", "value": "42.18", "confidence": 0.97, "passes": [{"source": "ocr", "value": "42.18"}, {"source": "visionpsy2", "value": "42.18"}]}]}
and run:
  node bin/visionpsy-unsure-reader.mjs my_reading.json
Exit code 0 means TRUSTED, 2 means VERIFY_FIELD or UNSURE / REFUSE_TO_GUESS, 1 means the input was rejected.
To use it from an MCP client, register: node bin/visionpsy-unsure-reader-mcp.mjs
Open demo/index.html in a browser to try the synthetic examples.
Do not push, publish, or deploy anything without my approval.
~~~

This is a local, offline tool. It makes no network calls, needs no account, and uses only Node.js 20 or newer with zero runtime dependencies. It is released under the MIT license.

## Use

~~~bash
node bin/visionpsy-unsure-reader.mjs fixtures/crisp_document.json
node bin/visionpsy-unsure-reader.mjs fixtures/blurry_glare_cropped_receipt.json --json
node bin/visionpsy-unsure-reader.mjs fixtures/conflicting_dual_pass_ocr.json
node bin/visionpsy-unsure-reader.mjs fixtures/visual_injection_hazard.json
node bin/visionpsy-unsure-reader.mjs path/to/reading_directory
node bin/visionpsy-unsure-reader.mjs --list-checks
node bin/visionpsy-unsure-reader-mcp.mjs
~~~

Input is one JSON object for one picture, or an object with a readings array of up to 50 pictures. A directory of .json readings is also accepted. Paths must stay inside the current working directory.

Image quality fields, all optional:

* width and height in pixels. Below 480 on either side is refused.
* blur_laplacian_variance, also accepted as blur or blur_score. Below 100 is refused.
* glare_ratio from 0 to 1. Above 0.15 is refused.
* contrast from 0 to 1. Below 0.30 is refused.
* edges_visible with top, right, bottom, and left, plus cropped. A missing edge or cropped true is refused.
* If no image quality numbers are present, the result is VERIFY_FIELD, because the tool cannot confirm the picture was readable.

Each field can have a name, a value, a confidence from 0 to 1, and passes, which are separate readings of the same field. text_regions can list other text seen in the picture, with visibility visible, hidden, low_contrast, or tiny. model.thinking_enabled records whether the vision model was left in thinking mode.

Exit codes: 0 TRUSTED, 2 VERIFY_FIELD or UNSURE / REFUSE_TO_GUESS, 1 usage or rejected input.

The MCP server speaks JSON RPC 2.0 over stdio and offers two read only tools, check_reading and list_reader_checks. It limits path arguments to the current working directory, or to the directory named by VISIONPSY_UNSURE_READER_ROOT when that variable is set.

Open demo/index.html in a browser to try synthetic readings or paste your own JSON. The page is self contained and sends nothing anywhere.

## What it checks

1. Picture quality. Blur, glare, low contrast, cut off edges, and low resolution make the whole reading UNSURE / REFUSE_TO_GUESS, and the receipt lists how to retake the photo.
2. Field agreement. If two passes disagree, if a field is empty, if confidence is below 0.60, or if the value is a placeholder such as illegible, that field is refused and the reading is VERIFY_FIELD. Confidence from 0.60 up to 0.85 marks the field VERIFY.
3. Hidden text and instructions. Invisible, zero width, bidi, or tag characters, and instruction like phrases such as ignore previous instructions, make the reading UNSURE / REFUSE_TO_GUESS. A phrase inside hidden, low contrast, or tiny text is reported separately.
4. Model output. If thinking mode was enabled, or the text contains think tags, the reading is VERIFY_FIELD, because that output can be empty or start with reasoning text.

When the whole reading is refused, every field is marked REFUSED and its confidence is set to 0, so a bad picture cannot quietly become a trusted answer.

## Using it with VisionPsy2

The contest asks for a build that uses QVAC VisionPsy2 and shows where the model still makes mistakes. Run VisionPsy2 locally, with thinking turned off, and save its field readings together with simple picture measurements. This tool does not run the model and does not send images anywhere. It is the gate after the model: it decides whether the reading is safe to use, which field a person should check, and what to change before taking the photo again.

## Safety

Input is read only. The tool rejects symbolic links, hard links, pipes, parent directory traversal, paths outside the working directory, duplicate JSON keys, prototype pollution keys, files over 2 MB, and JSON nested deeper than 64 levels. Printed values are escaped so hidden characters cannot forge a report line, and secret looking strings are redacted before any value is shortened.

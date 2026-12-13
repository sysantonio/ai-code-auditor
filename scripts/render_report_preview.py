"""Render and check all generated report pages in a disposable CI demo."""
from pathlib import Path
import pypdfium2 as pdfium

def main():
    directory=Path("workspace-demo")
    document=pdfium.PdfDocument(directory/"client-report.pdf")
    try:
        assert 1 <= len(document) <= 12, "unexpected demo pagination"
        for index in range(len(document)):
            page=document[index]
            try:
                bitmap=page.render(scale=1.5)
                try:
                    image=bitmap.to_pil().copy()
                    assert image.width>700 and image.height>1000
                    assert image.convert("L").getextrema()[0]<200, "empty page"
                    image.save(directory/f"report-preview-{index+1}.png")
                finally:
                    bitmap.close()
            finally:
                page.close()
        print("Rendered",len(document),"report pages")
    finally:
        document.close()

if __name__=="__main__":
    main()
